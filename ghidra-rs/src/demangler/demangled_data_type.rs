//! Port of `ghidra.app.util.demangler.DemangledDataType` (Ghidra 12.2 release): a demangled data
//! type, a name with the C++ decoration the demangler left on it (pointer levels, references,
//! arrays, `const`, a template, a namespace, ...).
//!
//! # Rust shape
//!
//! Java's `DemangledDataType extends DemangledType` and has the function pointer family
//! (`DemangledFunctionPointer`, `DemangledFunctionReference`, `DemangledFunctionIndirect`) as
//! subclasses. Here the base is a field ([`DemangledType`]: name, namespace, template, `const`,
//! `volatile`) and a function pointer is the optional [`DemangledFunctionPointer`] a data type
//! carries (`function`): such a type's signature is that of the function type
//! (`AbstractDemangledFunctionDefinitionDataType.getSignature`), as in Java.
//!
//! # Deviations
//!
//! * [`DemangledDataType::get_data_type`] answers a [`SignatureDataType`], the form in which this
//!   crate's function store holds the type of a parameter (see
//!   [`crate::program::model::data::function_definition_value`]), not a `DataType` object of a
//!   `DataTypeManager`; the program's types are the `named_types` of the [`DemangledTypeContext`].
//!   A demangled type the program does not know is a *name* in the category
//!   `/Demangler/<namespace>` (a placeholder structure, an undefined typedef, an enum, an
//!   anonymous function definition). The definition of such a type (the enum's size, the
//!   function definition's return type and parameters) is recorded in the context's
//!   `created_types`, and [`DemangledDataType::resolve_into_program`] puts it into the program's
//!   type store, as resolving the type into the program's `DataTypeManager` does.
//! * The program's type store files a named type under its category path
//!   ([`NamedTypeStore`]), so `findDataType` sees the categories of every stored type, and a
//!   placeholder an earlier resolve put into `/Demangler/<namespace>` is found, not recreated.

use std::cell::RefCell;

use crate::demangler::demangled::Demangled;
use crate::demangler::demangled_function_pointer::DemangledFunctionPointer;
use crate::demangler::demangled_template::DemangledTemplate;
use crate::demangler::demangled_type::DemangledType;
use crate::app::util::data_type_naming_util::set_mangled_anonymous_function_name;
use crate::program::model::data::function_definition_value::{
    FunctionDefinitionValue, NamedTypeDefinition, NamedTypeKind, ParameterValue, SignatureDataType,
    UNKNOWN_CALLING_CONVENTION,
};
use crate::program::model::data::named_type_store::NamedTypeStore;
use crate::program::model::symbol::namespace::DELIMITER;

/// `DemangledDataType.UNSIGNED`.
pub const UNSIGNED: &str = "unsigned";
/// `DemangledDataType.SIGNED`.
pub const SIGNED: &str = "signed";
/// `DemangledDataType.ARR_NOTATION`.
pub const ARR_NOTATION: &str = "[]";
/// `DemangledDataType.REF_NOTATION`.
pub const REF_NOTATION: &str = "&";
/// `DemangledDataType.RIGHT_REF_NOTATION`.
pub const RIGHT_REF_NOTATION: &str = "&&";
/// `DemangledDataType.PTR_NOTATION`.
pub const PTR_NOTATION: &str = "*";
/// `DemangledDataType.VOLATILE`.
pub const VOLATILE: &str = "volatile";
/// `DemangledDataType.COMPLEX`.
pub const COMPLEX: &str = "complex";
/// `DemangledDataType.CLASS`.
pub const CLASS: &str = "class";
/// `DemangledDataType.ENUM`.
pub const ENUM: &str = "enum";
/// `DemangledDataType.STRUCT`.
pub const STRUCT: &str = "struct";
/// `DemangledDataType.UNION`.
pub const UNION: &str = "union";
/// `DemangledDataType.CONST`.
pub const CONST: &str = "const";
/// `DemangledDataType.COCLASS`.
pub const COCLASS: &str = "coclass";
/// `DemangledDataType.COINTERFACE`.
pub const COINTERFACE: &str = "cointerface";

/// `DemangledDataType.VARARGS`.
pub const VARARGS: &str = "...";
/// `DemangledDataType.VOID`.
pub const VOID: &str = "void";
/// `DemangledDataType.BOOL`.
pub const BOOL: &str = "bool";
/// `DemangledDataType.CHAR`.
pub const CHAR: &str = "char";
/// `DemangledDataType.WCHAR_T`.
pub const WCHAR_T: &str = "wchar_t";
/// `DemangledDataType.WCHAR16`.
pub const WCHAR16: &str = "char16_t";
/// `DemangledDataType.WCHAR32`.
pub const WCHAR32: &str = "char32_t";
/// `DemangledDataType.CHAR8_T`.
pub const CHAR8_T: &str = "char8_t";
/// `DemangledDataType.SHORT`.
pub const SHORT: &str = "short";
/// `DemangledDataType.INT`.
pub const INT: &str = "int";
/// `DemangledDataType.INT0_T`.
pub const INT0_T: &str = "int0_t";
/// `DemangledDataType.LONG`.
pub const LONG: &str = "long";
/// `DemangledDataType.LONG_LONG`.
pub const LONG_LONG: &str = "long long";
/// `DemangledDataType.FLOAT`.
pub const FLOAT: &str = "float";
/// `DemangledDataType.FLOAT2`.
pub const FLOAT2: &str = "float2";
/// `DemangledDataType.DOUBLE`.
pub const DOUBLE: &str = "double";
/// `DemangledDataType.INT8`.
pub const INT8: &str = "__int8";
/// `DemangledDataType.INT16`.
pub const INT16: &str = "__int16";
/// `DemangledDataType.INT32`.
pub const INT32: &str = "__int32";
/// `DemangledDataType.INT64`.
pub const INT64: &str = "__int64";
/// `DemangledDataType.INT128`.
pub const INT128: &str = "__int128";
/// `DemangledDataType.FLOAT128`.
pub const FLOAT128: &str = "__float128";
/// `DemangledDataType.LONG_DOUBLE`.
pub const LONG_DOUBLE: &str = "long double";
/// `DemangledDataType.PTR64`.
pub const PTR64: &str = "__ptr64";
/// `DemangledDataType.STRING`.
pub const STRING: &str = "string";
/// `DemangledDataType.UNDEFINED`.
pub const UNDEFINED: &str = "undefined";
/// `DemangledDataType.UNALIGNED`.
pub const UNALIGNED: &str = "__unaligned";
/// `DemangledDataType.RESTRICT`.
pub const RESTRICT: &str = "__restrict";


/// `DemangledDataType.DEMANGLER_ANONYMOUS_FUNCTION_CATEGORY_PATH`.
pub const DEMANGLER_ANONYMOUS_FUNCTION_CATEGORY_PATH: &str = "/Demangler/!_anon_funcs_";

const UNSIGNED_CHAR: &str = "unsigned char";
const UNSIGNED_SHORT: &str = "unsigned short";
const UNSIGNED_INT: &str = "unsigned int";
const UNSIGNED_LONG: &str = "unsigned long";

/// `DemangledDataType.PRIMITIVES`.
pub const PRIMITIVES: [&str; 18] = [
    VOID, BOOL, CHAR, WCHAR_T, WCHAR16, WCHAR32, CHAR8_T, SHORT, INT, INT0_T, LONG, LONG_LONG, FLOAT, FLOAT2,
    DOUBLE, INT128, FLOAT128, LONG_DOUBLE,
];

/// What a demangled type needs of its program to become a [`SignatureDataType`]: the named
/// types the program's data type store holds and the sizes of its data organization.
#[derive(Debug, Clone, Default)]
pub struct DemangledTypeContext {
    /// The program's named types, by category path and name (`DataTypeManager.findDataTypes`).
    pub named_types: NamedTypeStore,
    /// `DataOrganization.getPointerSize()`.
    pub pointer_size: i32,
    /// `DataOrganization.getIntegerSize()`.
    pub integer_size: i32,
    /// `DataOrganization.getCharSize()`.
    pub char_size: i32,
    /// `DataOrganization.getShortSize()`.
    pub short_size: i32,
    /// `DataOrganization.getLongSize()`.
    pub long_size: i32,
    /// The definitions of the named types `getDataType` made (an anonymous function definition
    /// in `/Demangler/!_anon_funcs_`, an enum of the size its declared type has), by category
    /// path and name: the objects Java creates and leaves for the data type manager to resolve.
    pub created_types: RefCell<NamedTypeStore>,
}

impl DemangledTypeContext {
    /// The context of a 64-bit program with the `int` of 4 bytes and the `long` of
    /// `long_size` bytes.
    pub fn new(named_types: NamedTypeStore, pointer_size: i32, long_size: i32) -> Self {
        DemangledTypeContext {
            named_types,
            pointer_size,
            integer_size: 4,
            char_size: 1,
            short_size: 2,
            long_size,
            created_types: RefCell::new(NamedTypeStore::new()),
        }
    }
}

/// A demangled data type. See the module docs for the shape.
///
/// Mirrors `DemangledDataType`.
pub struct DemangledDataType {
    ty: DemangledType,
    array_dimensions: i32,
    is_class: bool,
    is_complex: bool,
    is_enum: bool,
    is_pointer64: bool,
    // Cannot be both lref and rref. Prior to C++11, we only had reference (& operator).
    is_lvalue_reference: bool,
    is_rvalue_reference: bool,
    is_signed: bool,
    is_struct: bool,
    is_template: bool,
    is_unaligned: bool,
    is_union: bool,
    is_unsigned: bool,
    is_var_args: bool,
    pointer_levels: i32,
    enum_type: Option<String>,
    is_restrict: bool,
    based_name: Option<String>,
    member_scope: Option<String>,
    is_coclass: bool,
    is_cointerface: bool,
    function: Option<Box<DemangledFunctionPointer>>,
}

impl std::fmt::Debug for DemangledDataType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DemangledDataType({})", self.get_signature())
    }
}

impl DemangledDataType {
    /// Mirrors `DemangledDataType(String mangled, String originaDemangled, String name)`.
    ///
    /// # Panics
    /// If `name` is blank (`IllegalArgumentException` in Java).
    pub fn new(mangled: impl Into<String>, original_demangled: impl Into<String>, name: &str) -> Self {
        DemangledDataType {
            ty: DemangledType::new(mangled, original_demangled, name),
            array_dimensions: 0,
            is_class: false,
            is_complex: false,
            is_enum: false,
            is_pointer64: false,
            is_lvalue_reference: false,
            is_rvalue_reference: false,
            is_signed: false,
            is_struct: false,
            is_template: false,
            is_unaligned: false,
            is_union: false,
            is_unsigned: false,
            is_var_args: false,
            pointer_levels: 0,
            enum_type: None,
            is_restrict: false,
            based_name: None,
            member_scope: None,
            is_coclass: false,
            is_cointerface: false,
            function: None,
        }
    }

    /// A function pointer as a data type (a `DemangledFunctionPointer` is a `DemangledDataType`
    /// in Java).
    pub fn from_function_pointer(function: DemangledFunctionPointer) -> Self {
        let mut dt = DemangledDataType::new(function.get_mangled_string(), function.get_original_demangled(), &function.get_name());
        dt.function = Some(Box::new(function));
        dt
    }

    /// The function pointer this type is, if it is one.
    pub fn function_pointer(&self) -> Option<&DemangledFunctionPointer> {
        self.function.as_deref()
    }

    /// Mutable counterpart of [`function_pointer`](Self::function_pointer).
    pub fn function_pointer_mut(&mut self) -> Option<&mut DemangledFunctionPointer> {
        self.function.as_deref_mut()
    }

    /// Whether this type is a function pointer (`instanceof DemangledFunctionPointer`).
    pub fn is_function_pointer(&self) -> bool {
        self.function.is_some()
    }

    /// The template of the type, if any (`getTemplate()`).
    pub fn get_template(&self) -> Option<&DemangledTemplate> {
        self.ty.template()
    }

    /// Mirrors `setTemplate(DemangledTemplate)`.
    pub fn set_template(&mut self, template: Option<DemangledTemplate>) {
        self.ty.set_template(template);
    }

    /// Mirrors `isConst()`.
    pub fn is_const(&self) -> bool {
        match &self.function {
            Some(function) => function.is_const(),
            None => self.ty.is_const(),
        }
    }

    /// Mirrors `setConst()`.
    pub fn set_const(&mut self) {
        match &mut self.function {
            Some(function) => function.set_const(),
            None => self.ty.set_const(),
        }
    }

    /// Mirrors `isVolatile()`.
    pub fn is_volatile(&self) -> bool {
        match &self.function {
            Some(function) => function.is_volatile(),
            None => self.ty.is_volatile(),
        }
    }

    /// Mirrors `setVolatile()`.
    pub fn set_volatile(&mut self) {
        match &mut self.function {
            Some(function) => function.set_volatile(),
            None => self.ty.set_volatile(),
        }
    }

    /// Removes and returns the namespace (Rust has no shared ownership of the boxed namespace
    /// Java hands from one type to another).
    pub fn take_namespace(&mut self) -> Option<Box<dyn Demangled>> {
        self.ty.namespace.take()
    }

    /// Mirrors `getPointerLevels()`.
    pub fn get_pointer_levels(&self) -> i32 {
        match &self.function {
            Some(function) => function.get_pointer_levels(),
            None => self.pointer_levels,
        }
    }

    /// Mirrors `incrementPointerLevels()`.
    pub fn increment_pointer_levels(&mut self) {
        match &mut self.function {
            Some(function) => function.increment_pointer_levels(),
            None => self.pointer_levels += 1,
        }
    }

    /// Mirrors `setArray(int)`.
    pub fn set_array(&mut self, dimensions: i32) {
        self.array_dimensions = dimensions;
    }

    /// Mirrors `getArrayDimensions()`.
    pub fn get_array_dimensions(&self) -> i32 {
        self.array_dimensions
    }

    /// Mirrors `setClass()`.
    pub fn set_class(&mut self) {
        self.is_class = true;
    }

    /// Mirrors `setComplex()`.
    pub fn set_complex(&mut self) {
        self.is_complex = true;
    }

    /// Mirrors `setEnum()`.
    pub fn set_enum(&mut self) {
        self.is_enum = true;
    }

    /// Mirrors `setPointer64()`.
    pub fn set_pointer64(&mut self) {
        match &mut self.function {
            Some(function) => function.set_pointer64(),
            None => self.is_pointer64 = true,
        }
    }

    /// Mirrors `setReference()`.
    pub fn set_reference(&mut self) {
        self.set_l_value_reference();
    }

    /// Mirrors `setLValueReference()`.
    pub fn set_l_value_reference(&mut self) {
        if let Some(function) = &mut self.function {
            function.set_l_value_reference();
        }
        self.is_lvalue_reference = true;
        // Cannot be both
        self.is_rvalue_reference = false;
    }

    /// rvalue reference; C++11. Mirrors `setRValueReference()`.
    pub fn set_r_value_reference(&mut self) {
        if let Some(function) = &mut self.function {
            function.set_r_value_reference();
        }
        self.is_rvalue_reference = true;
        // Cannot be both
        self.is_lvalue_reference = false;
    }

    /// Mirrors `setSigned()`.
    pub fn set_signed(&mut self) {
        self.is_signed = true;
    }

    /// Mirrors `setStruct()`.
    pub fn set_struct(&mut self) {
        self.is_struct = true;
    }

    /// Mirrors `setTemplate()` (the flag, not the template).
    pub fn set_is_template(&mut self) {
        self.is_template = true;
    }

    /// Mirrors `setUnion()`.
    pub fn set_union(&mut self) {
        self.is_union = true;
    }

    /// Mirrors `setCoclass()`.
    pub fn set_coclass(&mut self) {
        self.is_coclass = true;
    }

    /// Mirrors `setCointerface()`.
    pub fn set_cointerface(&mut self) {
        self.is_cointerface = true;
    }

    /// Mirrors `setUnsigned()`.
    pub fn set_unsigned(&mut self) {
        self.is_unsigned = true;
    }

    /// Mirrors `setUnaligned()`.
    pub fn set_unaligned(&mut self) {
        self.is_unaligned = true;
    }

    /// Mirrors `isUnaligned()`.
    pub fn is_unaligned(&self) -> bool {
        self.is_unaligned
    }

    /// Mirrors `setVarArgs()`.
    pub fn set_var_args(&mut self) {
        self.is_var_args = true;
    }

    /// Mirrors `setEnumType(String)`.
    pub fn set_enum_type(&mut self, enum_type: Option<String>) {
        self.enum_type = enum_type;
    }

    /// The declared type of an enum: Java's `setEnumType()` with no argument, which is the getter.
    pub fn get_enum_type(&self) -> Option<&str> {
        self.enum_type.as_deref()
    }

    /// Mirrors `setRestrict()`.
    pub fn set_restrict(&mut self) {
        self.is_restrict = true;
    }

    /// Mirrors `isRestrict()`.
    pub fn is_restrict(&self) -> bool {
        self.is_restrict
    }

    /// Mirrors `isArray()`.
    pub fn is_array(&self) -> bool {
        self.array_dimensions > 0
    }

    /// Mirrors `isClass()`.
    pub fn is_class(&self) -> bool {
        self.is_class
    }

    /// Mirrors `isComplex()`.
    pub fn is_complex(&self) -> bool {
        self.is_complex
    }

    /// Mirrors `isEnum()`.
    pub fn is_enum(&self) -> bool {
        self.is_enum
    }

    /// Mirrors `isPointer()`.
    pub fn is_pointer(&self) -> bool {
        self.get_pointer_levels() > 0
    }

    /// Mirrors `isPointer64()`.
    pub fn is_pointer64(&self) -> bool {
        match &self.function {
            Some(function) => function.is_pointer64(),
            None => self.is_pointer64,
        }
    }

    /// Mirrors `isReference()`.
    pub fn is_reference(&self) -> bool {
        self.is_l_value_reference() || self.is_r_value_reference()
    }

    /// Mirrors `isLValueReference()`.
    pub fn is_l_value_reference(&self) -> bool {
        match &self.function {
            Some(function) => function.is_l_value_reference(),
            None => self.is_lvalue_reference,
        }
    }

    /// Mirrors `isRValueReference()`.
    pub fn is_r_value_reference(&self) -> bool {
        match &self.function {
            Some(function) => function.is_r_value_reference(),
            None => self.is_rvalue_reference,
        }
    }

    /// Mirrors `isSigned()`.
    pub fn is_signed(&self) -> bool {
        self.is_signed
    }

    /// Mirrors `isStruct()`.
    pub fn is_struct(&self) -> bool {
        self.is_struct
    }

    /// Mirrors `isTemplate()` (the flag).
    pub fn is_template(&self) -> bool {
        self.is_template
    }

    /// Mirrors `isUnion()`.
    pub fn is_union(&self) -> bool {
        self.is_union
    }

    /// Mirrors `isCoclass()`.
    pub fn is_coclass(&self) -> bool {
        self.is_coclass
    }

    /// Mirrors `isCointerface()`.
    pub fn is_cointerface(&self) -> bool {
        self.is_cointerface
    }

    /// Mirrors `isUnsigned()`.
    pub fn is_unsigned(&self) -> bool {
        self.is_unsigned
    }

    /// Mirrors `isVarArgs()`.
    pub fn is_var_args(&self) -> bool {
        self.is_var_args
    }

    /// Mirrors `isVoid()`.
    pub fn is_void(&self) -> bool {
        self.get_name() == VOID
    }

    /// Mirrors `getBasedName()`.
    pub fn get_based_name(&self) -> Option<&str> {
        self.based_name.as_deref()
    }

    /// Mirrors `setBasedName(String)`.
    pub fn set_based_name(&mut self, based_name: Option<String>) {
        self.based_name = based_name;
    }

    /// Mirrors `getMemberScope()`.
    pub fn get_member_scope(&self) -> Option<&str> {
        self.member_scope.as_deref()
    }

    /// Mirrors `setMemberScope(String)`.
    pub fn set_member_scope(&mut self, member_scope: Option<String>) {
        self.member_scope = member_scope;
    }

    /// Mirrors `isPrimitive()`.
    pub fn is_primitive(&self) -> bool {
        let is_primitive_dt = !self.is_array()
            && !self.is_class
            && !self.is_complex
            && !self.is_enum
            && !self.is_pointer()
            && !self.is_pointer64()
            && !self.is_signed
            && !self.is_template
            && !self.is_union
            && !self.is_coclass
            && !self.is_cointerface
            && !self.is_var_args;
        is_primitive_dt && PRIMITIVES.contains(&self.get_name().as_str())
    }

    /// The category path a type of `namespace` lives in: `/Demangler/<outer>/.../<inner>`.
    ///
    /// Mirrors `getDemanglerCategoryPath(Demangled)`.
    pub fn demangler_category_path(namespace: Option<&dyn Demangled>) -> String {
        let mut names = Vec::new();
        let mut ns = namespace;
        while let Some(n) = ns {
            names.push(n.get_name());
            ns = n.get_namespace();
        }
        let mut path = String::from("/Demangler");
        for name in names.iter().rev() {
            path.push('/');
            path.push_str(name);
        }
        path
    }

    /// The placeholder structure the release makes for a type nothing in the program defines: a
    /// zero-length structure named `dt_name` in `/Demangler/<namespace>`.
    ///
    /// Mirrors `createPlaceHolderStructure(String, Demangled)`.
    ///
    /// # Panics
    /// If the name is blank (`IllegalArgumentException`).
    pub fn create_place_holder_structure(dt_name: &str, namespace: Option<&dyn Demangled>) -> SignatureDataType {
        assert!(!dt_name.trim().is_empty(), "Name cannot be blank");
        SignatureDataType::Named {
            kind: NamedTypeKind::Structure,
            category: Self::demangler_category_path(namespace),
            name: dt_name.to_string(),
        }
    }

    /// Converts this demangled data type into the corresponding data type of the program.
    ///
    /// Mirrors `getDataType(DataTypeManager)`; see the module docs for what the answer is.
    pub fn get_data_type(&self, ctx: &DemangledTypeContext) -> SignatureDataType {
        if let Some(function) = &self.function {
            return self.function_definition_data_type(function, ctx);
        }
        let name = self.get_name();
        let mut dt: Option<SignatureDataType> = None;

        if self.ty.namespace.is_none() {
            dt = self.get_built_in_type();
        }

        if dt.is_none() {
            dt = Self::find_data_type(ctx, self.ty.namespace.as_deref(), &name);

            // a typedef is looked through to its base type
            let base_kind = dt.as_ref().and_then(|found| Self::base_kind(found, ctx));
            let namespace = self.ty.namespace.as_deref();
            let category = Self::demangler_category_path(namespace);

            if self.is_struct {
                if base_kind != Some(NamedTypeKind::Structure) {
                    // Fill it with nonsense
                    dt = Some(Self::create_place_holder_structure(&name, namespace));
                }
            } else if self.is_union {
                if base_kind != Some(NamedTypeKind::Union) {
                    dt = Some(SignatureDataType::Named { kind: NamedTypeKind::Union, category, name: name.clone() });
                }
            } else if self.is_enum {
                if base_kind != Some(NamedTypeKind::Enum) {
                    // Can't tell how big an enum is from its name: the size of its declared type
                    let length = match self.enum_type.as_deref() {
                        None | Some(INT) | Some(UNSIGNED_INT) => ctx.integer_size,
                        Some(CHAR) | Some(UNSIGNED_CHAR) => ctx.char_size,
                        Some(SHORT) | Some(UNSIGNED_SHORT) => ctx.short_size,
                        Some(LONG) | Some(UNSIGNED_LONG) => ctx.long_size,
                        Some(_) => ctx.integer_size,
                    };
                    ctx.created_types.borrow_mut().insert_if_absent(
                        &category,
                        &name,
                        NamedTypeDefinition::Enum { length, signed: false, values: Vec::new() },
                    );
                    dt = Some(SignatureDataType::Named { kind: NamedTypeKind::Enum, category, name: name.clone() });
                }
            } else if self.is_class || name == STRING {
                if base_kind != Some(NamedTypeKind::Structure) {
                    // try creating empty structures for unknown types instead
                    dt = Some(Self::create_place_holder_structure(&name, namespace));
                }
            } else if dt.is_none() {
                // I don't know what this is. If it isn't pointed to, or isn't a referent, then
                // assume undefined typedef.
                if !(self.is_reference() || self.is_pointer()) {
                    dt = Some(SignatureDataType::Named { kind: NamedTypeKind::Typedef, category, name: name.clone() });
                } else {
                    // try creating empty structures for unknown types instead
                    dt = Some(Self::create_place_holder_structure(&name, namespace));
                }
            }
        }

        // `dt` is set on every path above (Java's `getDataType` never answers null there either)
        self.add_pointers(dt.unwrap_or(SignatureDataType::Default), ctx)
    }

    /// `AbstractDemangledFunctionDefinitionDataType.getDataType(DataTypeManager)`: an anonymous
    /// function definition named by its mangled signature, in `/Demangler/!_anon_funcs_`, as many
    /// pointers to it as the function type has levels, and one more for a reference. The
    /// definition is left in the context's `created_types`.
    fn function_definition_data_type(&self, function: &DemangledFunctionPointer, ctx: &DemangledTypeContext) -> SignatureDataType {
        let return_type = match function.get_return_type() {
            Some(return_type) => return_type.get_data_type(ctx),
            None => SignatureDataType::Default,
        };

        let parameters = function.get_parameters();
        let single_void_parameter =
            parameters.len() == 1 && parameters[0].get_data_type(ctx) == SignatureDataType::BuiltIn("void".to_string());
        let parameters: Vec<ParameterValue> = if single_void_parameter {
            Vec::new()
        } else {
            parameters
                .iter()
                .map(|parameter| ParameterValue {
                    name: String::new(),
                    data_type: parameter.get_data_type(ctx),
                    comment: None,
                })
                .collect()
        };

        let mut definition = FunctionDefinitionValue {
            name: function.get_name(),
            category: DEMANGLER_ANONYMOUS_FUNCTION_CATEGORY_PATH.to_string(),
            comment: None,
            return_type,
            parameters,
            has_var_args: false,
            has_no_return: false,
            calling_convention: UNKNOWN_CALLING_CONVENTION.to_string(),
        };
        set_mangled_anonymous_function_name(&mut definition);

        let existing = Self::find_data_type(ctx, function.get_namespace(), &function.get_name())
            .filter(|found| matches!(found, SignatureDataType::Named { kind: NamedTypeKind::FunctionDefinition, .. }));
        let dt = match existing {
            Some(existing) => existing,
            None => {
                let name = definition.name.clone();
                ctx.created_types.borrow_mut().insert_if_absent(
                    DEMANGLER_ANONYMOUS_FUNCTION_CATEGORY_PATH,
                    &name,
                    NamedTypeDefinition::FunctionDefinition(definition),
                );
                SignatureDataType::Named {
                    kind: NamedTypeKind::FunctionDefinition,
                    category: DEMANGLER_ANONYMOUS_FUNCTION_CATEGORY_PATH.to_string(),
                    name,
                }
            }
        };

        // This was also totally wonked in terms of type-emitting: the pointer levels and the
        // reference of the function type are pointers to the definition.
        Self::wrap_pointers(dt, function.get_pointer_levels(), function.is_reference(), ctx)
    }

    /// `DataTypeManager.resolve(dt, DEFAULT_HANDLER)` of a type this class made, into the
    /// program's type store: every placeholder it names (a structure or union with no fields, an
    /// enum with no values, a typedef of `undefined`) that the store does not define yet becomes
    /// that definition; a name the store defines is kept. Applying a signature resolves the types
    /// of its parameters and return value this way, which is how `/Demangler/<namespace>/<name>`
    /// comes to hold the class structures of a program.
    pub fn resolve_into_program(
        program: &crate::program::database::program_db::ProgramDB,
        dt: &SignatureDataType,
        ctx: &DemangledTypeContext,
    ) {
        use crate::program::model::data::function_definition_value::CompositeValue;
        match dt {
            SignatureDataType::Pointer { target: Some(target), .. } => Self::resolve_into_program(program, target, ctx),
            SignatureDataType::Array { element, .. } => Self::resolve_into_program(program, element, ctx),
            // a typedef `getBuiltInType` makes of a fixed-size integer or `float16` (`__uint64` ...): resolved into the root
            // category with its base type, which the decompiler is given as the `<def>` of the name
            SignatureDataType::Named { kind: NamedTypeKind::Typedef, category, name }
                if category.is_empty() && Self::built_in_typedef_base(name).is_some() =>
            {
                if program.named_type_definitions().contains(category, name) {
                    return;
                }
                if let Some((base, length)) = Self::built_in_typedef_base(name) {
                    program.set_named_type_definition(
                        category,
                        name,
                        NamedTypeDefinition::Typedef { target: SignatureDataType::BuiltIn(base.to_string()), length },
                    );
                }
            }
            SignatureDataType::Named { kind, category, name } if category.starts_with("/Demangler") => {
                if program.named_type_definitions().contains(category, name) {
                    return;
                }
                let definition = match kind {
                    NamedTypeKind::Structure => {
                        NamedTypeDefinition::Structure(CompositeValue { length: 0, alignment: 1, components: Vec::new() })
                    }
                    NamedTypeKind::Union => {
                        NamedTypeDefinition::Union(CompositeValue { length: 0, alignment: 1, components: Vec::new() })
                    }
                    NamedTypeKind::Enum => ctx.created_types.borrow().get(category, name).cloned().unwrap_or(
                        NamedTypeDefinition::Enum { length: ctx.integer_size, signed: false, values: Vec::new() },
                    ),
                    NamedTypeKind::Typedef => NamedTypeDefinition::Typedef { target: SignatureDataType::Default, length: 1 },
                    NamedTypeKind::FunctionDefinition => match ctx.created_types.borrow().get(category, name).cloned() {
                        Some(definition) => definition,
                        None => return,
                    },
                };
                program.set_named_type_definition(category, name, definition.clone());
                // resolving a function definition resolves its return and parameter types
                if let NamedTypeDefinition::FunctionDefinition(function) = &definition {
                    Self::resolve_into_program(program, &function.return_type, ctx);
                    for parameter in &function.parameters {
                        Self::resolve_into_program(program, &parameter.data_type, ctx);
                    }
                }
            }
            _ => {}
        }
    }

    /// The built-in a typedef of `getBuiltInType` is of, and its length: `__int8`..`__uint64` are typedefs of the C99
    /// `int8_t`..`uint64_t`, `__int128` and `__uint128` of `Integer16DataType` and `UnsignedInteger16DataType` (`int16`
    /// and `uint16`, named for their size), `__float128` of `Float16DataType`.
    fn built_in_typedef_base(name: &str) -> Option<(&'static str, i32)> {
        Some(match name {
            "__int8" => ("int8_t", 1),
            "__uint8" => ("uint8_t", 1),
            "__int16" => ("int16_t", 2),
            "__uint16" => ("uint16_t", 2),
            "__int32" => ("int32_t", 4),
            "__uint32" => ("uint32_t", 4),
            "__int64" => ("int64_t", 8),
            "__uint64" => ("uint64_t", 8),
            "__int128" => ("int16", 16),
            "__uint128" => ("uint16", 16),
            "__float128" => ("float16", 16),
            _ => return None,
        })
    }

    fn add_pointers(&self, dt: SignatureDataType, ctx: &DemangledTypeContext) -> SignatureDataType {
        Self::wrap_pointers(dt, self.pointer_levels, self.is_lvalue_reference || self.is_rvalue_reference, ctx)
    }

    /// `PointerDataType.getPointer(dt, dataTypeManager)` once for each pointer level, and once
    /// more for a reference.
    fn wrap_pointers(mut dt: SignatureDataType, pointer_levels: i32, is_reference: bool, ctx: &DemangledTypeContext) -> SignatureDataType {
        let pointer_size = if ctx.pointer_size > 0 { ctx.pointer_size } else { 8 };
        for _ in 0..pointer_levels {
            dt = SignatureDataType::Pointer { target: Some(Box::new(dt)), length: pointer_size };
        }
        if is_reference {
            // Placeholder in prep for more lref/rref work
            dt = SignatureDataType::Pointer { target: Some(Box::new(dt)), length: pointer_size };
        }
        dt
    }

    /// The kind of the type a named type is, looking through a typedef (`TypeDef.getBaseDataType`).
    fn base_kind(dt: &SignatureDataType, ctx: &DemangledTypeContext) -> Option<NamedTypeKind> {
        let mut current = dt;
        for _ in 0..16 {
            match current {
                SignatureDataType::Named { kind: NamedTypeKind::Typedef, category, name } => {
                    match ctx.named_types.get(category, name) {
                        Some(NamedTypeDefinition::Typedef { target, .. }) => current = target,
                        _ => return Some(NamedTypeKind::Typedef),
                    }
                }
                SignatureDataType::Named { kind, .. } => return Some(*kind),
                _ => return None,
            }
        }
        None
    }

    fn get_built_in_type(&self) -> Option<SignatureDataType> {
        let name = self.get_demangled_name();
        let unsigned = self.is_unsigned;
        let built_in = |n: &str| Some(SignatureDataType::BuiltIn(n.to_string()));
        // `new TypedefDataType(name, builtin)` of a built-in's clone
        let typedef_of = |n: &str| {
            Some(SignatureDataType::Named { kind: NamedTypeKind::Typedef, category: String::new(), name: n.to_string() })
        };
        match name.as_str() {
            BOOL => built_in("bool"),
            VOID => built_in("void"),
            CHAR => built_in(if unsigned { "uchar" } else { "char" }),
            WCHAR_T => built_in("wchar_t"),
            WCHAR16 => built_in("wchar16"),
            WCHAR32 => built_in("wchar32"),
            CHAR8_T => built_in("uchar"),
            SHORT => built_in(if unsigned { "ushort" } else { "short" }),
            INT => built_in(if unsigned { "uint" } else { "int" }),
            LONG => built_in(if unsigned { "ulong" } else { "long" }),
            LONG_LONG => built_in(if unsigned { "ulonglong" } else { "longlong" }),
            UNSIGNED => built_in("uint"),
            FLOAT => built_in("float"),
            FLOAT2 => built_in("float2"),
            FLOAT128 => typedef_of(FLOAT128),
            DOUBLE => built_in("double"),
            LONG_DOUBLE => built_in("longdouble"),
            INT8 => typedef_of(if unsigned { "__uint8" } else { INT8 }),
            INT16 => typedef_of(if unsigned { "__uint16" } else { INT16 }),
            INT32 => typedef_of(if unsigned { "__uint32" } else { INT32 }),
            INT64 => typedef_of(if unsigned { "__uint64" } else { INT64 }),
            INT128 => typedef_of(if unsigned { "__uint128" } else { INT128 }),
            UNDEFINED => Some(SignatureDataType::Default),
            _ => None,
        }
    }

    /// Finds a non-builtin type of the program by name: the one in the root category if the type
    /// has no namespace, otherwise the one whose category matches the namespace. Of the types
    /// the program holds of that name (`findDataTypes`, in category-path order), a type with no
    /// namespace is the one in the root category, else the last one seen; with a namespace it is
    /// the last whose category ends in the namespace's names, else none.
    ///
    /// Mirrors `findDataType(DataTypeManager, Demangled, String)`.
    pub fn find_data_type(
        ctx: &DemangledTypeContext,
        namespace: Option<&dyn Demangled>,
        dt_name: &str,
    ) -> Option<SignatureDataType> {
        let mut any_dt = None;
        let mut preferred = None;
        for (category, definition) in ctx.named_types.find_data_types(dt_name) {
            let kind = match definition {
                NamedTypeDefinition::Typedef { .. } => NamedTypeKind::Typedef,
                NamedTypeDefinition::FunctionDefinition(_) => NamedTypeKind::FunctionDefinition,
                NamedTypeDefinition::Structure(_) => NamedTypeKind::Structure,
                NamedTypeDefinition::Union(_) => NamedTypeKind::Union,
                NamedTypeDefinition::Enum { .. } => NamedTypeKind::Enum,
            };
            let found = SignatureDataType::Named { kind, category: category.clone(), name: dt_name.to_string() };
            // use the datatype that exists in the root category, otherwise just pick the first one
            if namespace.is_none() {
                if Self::is_root_category(category) {
                    return Some(found);
                }
                any_dt = Some(found.clone());
            }
            if Self::is_namespace_category_match(category, namespace) {
                preferred = Some(found);
            }
        }
        preferred.or(any_dt)
    }

    fn is_root_category(category: &str) -> bool {
        category.is_empty() || category == "/"
    }

    /// Mirrors `isNamespaceCategoryMatch(DataType, Demangled)`: whether the category path ends
    /// in the names of the namespace, innermost last.
    fn is_namespace_category_match(category: &str, namespace: Option<&dyn Demangled>) -> bool {
        let mut names: Vec<&str> = category.split('/').filter(|part| !part.is_empty()).collect();
        let mut ns = namespace;
        while let Some(n) = ns {
            match names.pop() {
                Some(last) if last == n.get_name() => {}
                _ => return false,
            }
            ns = n.get_namespace();
        }
        true
    }

    /// Mirrors `getSignature()`.
    pub fn get_signature(&self) -> String {
        if let Some(function) = &self.function {
            return Demangled::get_signature(function.as_ref());
        }
        let mut buffer = String::new();

        if self.is_union {
            buffer.push_str(UNION);
            buffer.push(' ');
        }
        if self.is_struct {
            buffer.push_str(STRUCT);
            buffer.push(' ');
        }
        if self.is_enum {
            buffer.push_str(ENUM);
            buffer.push(' ');
            if let Some(enum_type) = self.enum_type.as_deref() {
                if enum_type != "int" {
                    buffer.push_str(enum_type);
                    buffer.push(' ');
                }
            }
        }
        if self.is_class {
            buffer.push_str(CLASS);
            buffer.push(' ');
        }
        if self.is_coclass {
            buffer.push_str(COCLASS);
            buffer.push(' ');
        }
        if self.is_cointerface {
            buffer.push_str(COINTERFACE);
            buffer.push(' ');
        }
        if self.is_complex {
            buffer.push_str(COMPLEX);
            buffer.push(' ');
        }
        if self.is_signed {
            buffer.push_str(SIGNED);
            buffer.push(' ');
        }
        if self.is_unsigned {
            buffer.push_str(UNSIGNED);
            buffer.push(' ');
        }

        if let Some(namespace) = self.get_namespace() {
            buffer.push_str(&namespace.get_namespace_string());
            buffer.push_str(DELIMITER);
        }

        buffer.push_str(&self.get_demangled_name());

        if let Some(template) = self.get_template() {
            buffer.push_str(&template.to_template());
        }

        if self.is_const() {
            buffer.push(' ');
            buffer.push_str(CONST);
        }

        if self.is_volatile() {
            buffer.push(' ');
            buffer.push_str(VOLATILE);
        }

        if let Some(based_name) = &self.based_name {
            buffer.push(' ');
            buffer.push_str(based_name);
        }

        if let Some(member_scope) = &self.member_scope {
            if !member_scope.is_empty() {
                buffer.push(' ');
                buffer.push_str(member_scope);
                buffer.push_str("::");
            }
        }

        if self.is_unaligned {
            buffer.push(' ');
            buffer.push_str(UNALIGNED);
        }

        if self.pointer_levels >= 1 {
            buffer.push(' ');
            buffer.push_str(PTR_NOTATION);
        }

        if self.is_lvalue_reference {
            buffer.push(' ');
            buffer.push_str(REF_NOTATION);
        } else if self.is_rvalue_reference {
            buffer.push(' ');
            buffer.push_str(RIGHT_REF_NOTATION);
        }

        // the order of __ptr64 and __restrict can vary--with fuzzing...
        if self.is_pointer64 {
            buffer.push(' ');
            buffer.push_str(PTR64);
        }

        if self.is_restrict {
            buffer.push(' ');
            buffer.push_str(RESTRICT);
        }

        for _ in 1..self.pointer_levels {
            buffer.push(' ');
            buffer.push_str(PTR_NOTATION);
        }

        if self.is_array() {
            // only put subscript on if the name doesn't have it
            if !has_array_subscript(&self.get_name()) {
                for _ in 0..self.array_dimensions {
                    buffer.push_str(ARR_NOTATION);
                }
            }
        }
        buffer
    }
}

/// `ARRAY_SUBSCRIPT_PATTERN.matcher(name).find()`: `\[\d*\]` anywhere in the text.
fn has_array_subscript(name: &str) -> bool {
    let bytes = name.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'[' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b']' {
                return true;
            }
        }
        i += 1;
    }
    false
}

impl Demangled for DemangledDataType {
    fn set_mangled_context(&mut self, mangled_context: crate::demangler::mangled_context::MangledContext) {
        self.ty.set_mangled_context(mangled_context);
    }

    fn get_mangled_context(&self) -> Option<crate::demangler::mangled_context::MangledContext> {
        self.ty.get_mangled_context()
    }

    fn get_mangled_string(&self) -> String {
        self.ty.get_mangled_string()
    }

    fn get_original_demangled(&self) -> String {
        self.ty.get_original_demangled()
    }

    fn get_name(&self) -> String {
        self.ty.get_name()
    }

    fn set_name(&mut self, name: &str) {
        self.ty.set_name(name);
    }

    fn get_demangled_name(&self) -> String {
        self.ty.get_demangled_name()
    }

    fn get_namespace(&self) -> Option<&dyn Demangled> {
        self.ty.get_namespace()
    }

    fn get_namespace_mut(&mut self) -> Option<&mut (dyn Demangled + 'static)> {
        self.ty.get_namespace_mut()
    }

    fn set_namespace(&mut self, namespace: Option<Box<dyn Demangled>>) {
        self.ty.set_namespace(namespace);
    }

    fn get_namespace_string(&self) -> String {
        self.ty.get_namespace_string()
    }

    fn get_namespace_name(&self) -> String {
        self.ty.get_namespace_name()
    }

    fn get_signature(&self) -> String {
        DemangledDataType::get_signature(self)
    }
}

impl std::fmt::Display for DemangledDataType {
    /// Mirrors `toString()`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.get_signature())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::demangler::demangled_template::DemangledTemplate;

    fn dt(name: &str) -> DemangledDataType {
        DemangledDataType::new("m", "o", name)
    }

    fn ctx() -> DemangledTypeContext {
        DemangledTypeContext::new(NamedTypeStore::new(), 8, 8)
    }

    #[test]
    fn the_signature_composes_qualifiers_pointers_and_references_in_release_order() {
        let mut t = dt("int");
        t.set_unsigned();
        t.set_const();
        t.increment_pointer_levels();
        t.increment_pointer_levels();
        t.set_l_value_reference();
        assert_eq!(t.get_signature(), "unsigned int const * & *");
        let mut r = dt("Foo");
        r.set_r_value_reference();
        assert_eq!(r.get_signature(), "Foo &&");
        r.set_l_value_reference();
        assert!(!r.is_r_value_reference());
        assert_eq!(r.get_signature(), "Foo &");
    }

    #[test]
    fn arrays_add_subscripts_unless_the_name_has_them() {
        let mut a = dt("int");
        a.set_array(2);
        assert_eq!(a.get_signature(), "int[][]");
        let mut b = dt("char[8]");
        b.set_array(1);
        assert_eq!(b.get_signature(), "char[8]");
    }

    #[test]
    fn built_ins_map_to_the_programs_type_names() {
        let c = ctx();
        assert_eq!(dt("int").get_data_type(&c), SignatureDataType::BuiltIn("int".into()));
        let mut u = dt("long");
        u.set_unsigned();
        assert_eq!(u.get_data_type(&c), SignatureDataType::BuiltIn("ulong".into()));
        assert_eq!(dt("undefined").get_data_type(&c), SignatureDataType::Default);
        let mut p = dt("char");
        p.increment_pointer_levels();
        let sig = p.get_data_type(&c);
        assert_eq!(sig.display_name(), "char *");
    }

    #[test]
    fn unknown_types_become_placeholders_in_the_demangler_category() {
        let c = ctx();
        // not pointed to: an undefined typedef
        assert_eq!(
            dt("Thing").get_data_type(&c),
            SignatureDataType::Named { kind: NamedTypeKind::Typedef, category: "/Demangler".into(), name: "Thing".into() }
        );
        // pointed to: a placeholder structure, in the category of its namespace
        let mut p = dt("Rect");
        p.set_namespace(Some(Box::new(DemangledType::new("m", "o", "geo"))));
        p.increment_pointer_levels();
        let sig = p.get_data_type(&c);
        assert_eq!(sig.display_name(), "Rect *");
        match sig {
            SignatureDataType::Pointer { target: Some(target), length: 8 } => assert_eq!(
                *target,
                SignatureDataType::Named {
                    kind: NamedTypeKind::Structure,
                    category: "/Demangler/geo".into(),
                    name: "Rect".into()
                }
            ),
            other => panic!("{other:?}"),
        }
        // a class is a placeholder structure even by value
        let mut class = dt("Widget");
        class.set_class();
        assert!(matches!(
            class.get_data_type(&c),
            SignatureDataType::Named { kind: NamedTypeKind::Structure, .. }
        ));
    }

    /// `unsigned __int64` resolves into the program as the typedef `__uint64` of the 8-byte unsigned integer `uint64_t`, so
    /// the decompiler can be given it by value (a function returning `__uint64` has its signature applied).
    #[test]
    fn a_resolved_built_in_typedef_is_the_program_typedef_of_its_integer() {
        let (program, _) = crate::program::database::program_db::tests::test_program();
        let c = ctx();
        let mut u = dt("__int64");
        u.set_unsigned();
        let sig = u.get_data_type(&c);
        DemangledDataType::resolve_into_program(&program, &sig, &c);
        DemangledDataType::resolve_into_program(&program, &dt("__int8").get_data_type(&c), &c);
        DemangledDataType::resolve_into_program(&program, &dt("__float128").get_data_type(&c), &c);
        let named = program.named_type_definitions();
        assert_eq!(
            named.get("/", "__uint64"),
            Some(&NamedTypeDefinition::Typedef { target: SignatureDataType::BuiltIn("uint64_t".into()), length: 8 })
        );
        assert_eq!(
            named.get("/", "__int8"),
            Some(&NamedTypeDefinition::Typedef { target: SignatureDataType::BuiltIn("int8_t".into()), length: 1 })
        );
        assert_eq!(
            named.get("/", "__float128"),
            Some(&NamedTypeDefinition::Typedef { target: SignatureDataType::BuiltIn("float16".into()), length: 16 })
        );
        // a pointer to it resolves the typedef it points at
        let (program, _) = crate::program::database::program_db::tests::test_program();
        let mut p = dt("__int32");
        p.set_unsigned();
        p.increment_pointer_levels();
        DemangledDataType::resolve_into_program(&program, &p.get_data_type(&c), &c);
        assert!(program.named_type_definitions().contains("/", "__uint32"));
        // a definition the program already has is kept
        let own = NamedTypeDefinition::Typedef { target: SignatureDataType::BuiltIn("ulong".into()), length: 8 };
        program.set_named_type_definition("/", "__uint64", own.clone());
        DemangledDataType::resolve_into_program(&program, &sig, &c);
        assert_eq!(program.named_type_definitions().get("/", "__uint64"), Some(&own));
    }

    #[test]
    fn the_programs_own_types_win_over_placeholders() {
        let mut named = NamedTypeStore::new();
        named.insert(
            "/",
            "size_t",
            NamedTypeDefinition::Typedef { target: SignatureDataType::BuiltIn("ulong".into()), length: 8 },
        );
        let c = DemangledTypeContext::new(named, 8, 8);
        assert_eq!(
            dt("size_t").get_data_type(&c),
            SignatureDataType::Named { kind: NamedTypeKind::Typedef, category: "/".into(), name: "size_t".into() }
        );
    }

    #[test]
    fn a_function_pointer_signature_is_the_function_types() {
        let mut fp = DemangledFunctionPointer::new("m", "o");
        let mut ret = dt("int");
        ret.increment_pointer_levels();
        fp.set_return_type(dt("long"));
        fp.add_parameter(dt("char"));
        let t = DemangledDataType::from_function_pointer(fp);
        assert!(t.is_function_pointer());
        assert_eq!(t.get_signature(), "long (*)(char)");
        assert!(t.function_pointer().is_some());
    }

    // ---- getDataType of a function pointer / function definition ------------------------------

    fn anon(name: &str) -> SignatureDataType {
        SignatureDataType::Named {
            kind: NamedTypeKind::FunctionDefinition,
            category: DEMANGLER_ANONYMOUS_FUNCTION_CATEGORY_PATH.into(),
            name: name.into(),
        }
    }

    fn pointer_to(target: SignatureDataType) -> SignatureDataType {
        SignatureDataType::Pointer { target: Some(Box::new(target)), length: 8 }
    }

    fn created_function(c: &DemangledTypeContext, name: &str) -> FunctionDefinitionValue {
        match c.created_types.borrow().get(DEMANGLER_ANONYMOUS_FUNCTION_CATEGORY_PATH, name) {
            Some(NamedTypeDefinition::FunctionDefinition(definition)) => definition.clone(),
            other => panic!("{name}: {other:?}"),
        }
    }

    fn definition_named(name: &str, category: &str) -> FunctionDefinitionValue {
        FunctionDefinitionValue {
            name: name.into(),
            category: category.into(),
            comment: None,
            return_type: SignatureDataType::Default,
            parameters: Vec::new(),
            has_var_args: false,
            has_no_return: false,
            calling_convention: UNKNOWN_CALLING_CONVENTION.into(),
        }
    }

    #[test]
    fn a_function_pointer_is_a_pointer_to_an_anonymous_definition_named_by_its_signature() {
        let c = ctx();
        let mut fp = DemangledFunctionPointer::new("m", "o");
        fp.set_return_type(dt("long"));
        fp.set_calling_convention("__cdecl");
        fp.add_parameter(dt("char"));
        let mut text = dt("char");
        text.increment_pointer_levels();
        fp.add_parameter(text);
        let sig = DemangledDataType::from_function_pointer(fp).get_data_type(&c);
        assert_eq!(sig, pointer_to(anon("_func_long_char_char_ptr")));
        let definition = created_function(&c, "_func_long_char_char_ptr");
        assert_eq!(definition.category, "/Demangler/!_anon_funcs_");
        assert_eq!(definition.return_type, SignatureDataType::BuiltIn("long".into()));
        assert_eq!(definition.parameters.len(), 2);
        assert_eq!(definition.parameters[0].data_type, SignatureDataType::BuiltIn("char".into()));
        assert_eq!(definition.parameters[0].name, "");
        assert_eq!(definition.parameters[1].data_type.display_name(), "char *");
        // the calling convention of the demangled function is not on the definition, as in Java
        assert_eq!(definition.calling_convention, UNKNOWN_CALLING_CONVENTION);
        assert!(!definition.has_var_args && !definition.has_no_return);
    }

    #[test]
    fn a_single_void_parameter_is_no_parameter_and_no_return_type_is_undefined() {
        let c = ctx();
        let mut fp = DemangledFunctionPointer::new("m", "o");
        fp.add_parameter(dt("void"));
        let sig = DemangledDataType::from_function_pointer(fp).get_data_type(&c);
        assert_eq!(sig, pointer_to(anon("_func_undefined")));
        assert!(created_function(&c, "_func_undefined").parameters.is_empty());

        // a pointer to void is a parameter
        let c = ctx();
        let mut fp = DemangledFunctionPointer::new("m", "o");
        fp.set_return_type(dt("void"));
        let mut v = dt("void");
        v.increment_pointer_levels();
        fp.add_parameter(v);
        let sig = DemangledDataType::from_function_pointer(fp).get_data_type(&c);
        assert_eq!(sig, pointer_to(anon("_func_void_void_ptr")));
        assert_eq!(created_function(&c, "_func_void_void_ptr").parameters.len(), 1);

        // two parameters, the first void: both kept
        let c = ctx();
        let mut fp = DemangledFunctionPointer::new("m", "o");
        fp.set_return_type(dt("int"));
        fp.add_parameter(dt("void"));
        fp.add_parameter(dt("int"));
        DemangledDataType::from_function_pointer(fp).get_data_type(&c);
        assert_eq!(created_function(&c, "_func_int_void_int").parameters.len(), 2);
    }

    #[test]
    fn pointer_levels_const_and_references_of_a_function_type_wrap_the_definition() {
        let c = ctx();
        let mut fp = DemangledFunctionPointer::new("m", "o");
        fp.set_return_type(dt("int"));
        let mut t = DemangledDataType::from_function_pointer(fp);
        assert!(t.is_pointer() && t.get_pointer_levels() == 1);
        t.increment_pointer_levels();
        // const and volatile are not part of the data type
        t.set_const();
        t.set_volatile();
        assert_eq!(t.get_data_type(&c), pointer_to(pointer_to(anon("_func_int"))));

        // a function reference has no pointer level of its own: the definition itself, and a
        // reference to it is a pointer
        let c = ctx();
        let mut fr = DemangledFunctionPointer::new_reference("m", "o");
        fr.set_return_type(dt("int"));
        let mut r = DemangledDataType::from_function_pointer(fr);
        assert!(!r.is_pointer());
        assert_eq!(r.get_data_type(&c), anon("_func_int"));
        r.set_reference();
        assert!(r.is_reference() && r.is_l_value_reference() && !r.is_r_value_reference());
        assert_eq!(r.get_data_type(&c), pointer_to(anon("_func_int")));
        r.set_r_value_reference();
        assert!(r.is_r_value_reference() && !r.is_l_value_reference());
        assert_eq!(r.get_data_type(&c), pointer_to(anon("_func_int")));

        let mut fi = DemangledFunctionPointer::new_indirect("m", "o");
        fi.set_return_type(dt("char"));
        assert_eq!(DemangledDataType::from_function_pointer(fi).get_data_type(&ctx()), anon("_func_char"));
    }

    #[test]
    fn a_function_pointer_in_a_function_pointer_is_named_in_the_outer_name() {
        let c = ctx();
        let mut inner = DemangledFunctionPointer::new("m", "o");
        inner.set_return_type(dt("int"));
        let mut outer = DemangledFunctionPointer::new("m", "o");
        outer.set_return_type(dt("void"));
        outer.add_parameter(DemangledDataType::from_function_pointer(inner));
        let sig = DemangledDataType::from_function_pointer(outer).get_data_type(&c);
        assert_eq!(sig, pointer_to(anon("_func_void__func_int_ptr")));
        let definition = created_function(&c, "_func_void__func_int_ptr");
        assert_eq!(definition.parameters[0].data_type, pointer_to(anon("_func_int")));
        assert!(c.created_types.borrow().contains(DEMANGLER_ANONYMOUS_FUNCTION_CATEGORY_PATH, "_func_int"));
    }

    #[test]
    fn a_function_definition_of_the_programs_that_has_the_types_name_is_kept() {
        // the type's own name (`FuncDefN`) is looked up in the program, as in Java
        let mut fp = DemangledFunctionPointer::new("m", "o");
        fp.set_return_type(dt("int"));
        let name = fp.get_name();
        assert!(name.starts_with("FuncDef"));
        let mut named = NamedTypeStore::new();
        named.insert("/mine", &name, NamedTypeDefinition::FunctionDefinition(definition_named(&name, "/mine")));
        let c = DemangledTypeContext::new(named, 8, 8);
        let sig = DemangledDataType::from_function_pointer(fp).get_data_type(&c);
        assert_eq!(
            sig,
            pointer_to(SignatureDataType::Named {
                kind: NamedTypeKind::FunctionDefinition,
                category: "/mine".into(),
                name
            })
        );
        assert!(c.created_types.borrow().is_empty());

        // a type of that name that is not a function definition is not used
        let mut fp = DemangledFunctionPointer::new("m", "o");
        fp.set_return_type(dt("int"));
        let mut named = NamedTypeStore::new();
        named.insert("/", &fp.get_name(), NamedTypeDefinition::Typedef { target: SignatureDataType::Default, length: 1 });
        let c = DemangledTypeContext::new(named, 8, 8);
        let sig = DemangledDataType::from_function_pointer(fp).get_data_type(&c);
        assert_eq!(sig, pointer_to(anon("_func_int")));
    }

    #[test]
    fn each_function_type_gets_its_own_default_name() {
        let a = DemangledFunctionPointer::new("m", "o");
        let b = DemangledFunctionPointer::new_reference("m", "o");
        assert_ne!(a.get_name(), b.get_name());
        assert!(a.get_name().starts_with("FuncDef") && b.get_name().starts_with("FuncDef"));
        let wrapped = DemangledDataType::from_function_pointer(a);
        assert!(wrapped.get_name().starts_with("FuncDef"));
    }

    #[test]
    fn resolving_a_function_pointer_puts_the_definition_and_its_types_into_the_program() {
        let (program, _) = crate::program::database::program_db::tests::test_program();
        let c = ctx();
        let mut fp = DemangledFunctionPointer::new("m", "o");
        let mut ret = dt("Widget");
        ret.set_class();
        fp.set_return_type(ret);
        let mut param = dt("Gadget");
        param.set_class();
        param.increment_pointer_levels();
        fp.add_parameter(param);
        let sig = DemangledDataType::from_function_pointer(fp).get_data_type(&c);
        DemangledDataType::resolve_into_program(&program, &sig, &c);
        let named = program.named_type_definitions();
        match named.get("/Demangler/!_anon_funcs_", "_func_Widget_Gadget_ptr") {
            Some(NamedTypeDefinition::FunctionDefinition(definition)) => {
                assert_eq!(definition.category, "/Demangler/!_anon_funcs_");
                assert_eq!(definition.parameters.len(), 1);
            }
            other => panic!("{other:?}"),
        }
        // the structures the definition names are in the program too
        assert!(matches!(named.get("/Demangler", "Widget"), Some(NamedTypeDefinition::Structure(_))));
        assert!(matches!(named.get("/Demangler", "Gadget"), Some(NamedTypeDefinition::Structure(_))));
        // and under no other category
        assert_eq!(named.find_data_types("Widget").len(), 1);
    }

    // ---- enums, arrays, templates and the types the program already has ----------------------

    #[test]
    fn an_enum_has_the_size_of_its_declared_type() {
        for (declared, expected) in [
            (None, 4),
            (Some("int"), 4),
            (Some("unsigned int"), 4),
            (Some("char"), 1),
            (Some("unsigned char"), 1),
            (Some("short"), 2),
            (Some("unsigned short"), 2),
            (Some("long"), 4),
            (Some("unsigned long"), 4),
            (Some("__int64"), 4),
        ] {
            let c = DemangledTypeContext::new(NamedTypeStore::new(), 8, 4);
            let mut e = dt("Color");
            e.set_enum();
            e.set_enum_type(declared.map(str::to_string));
            assert_eq!(e.get_enum_type(), declared);
            let sig = e.get_data_type(&c);
            assert_eq!(
                sig,
                SignatureDataType::Named { kind: NamedTypeKind::Enum, category: "/Demangler".into(), name: "Color".into() }
            );
            let created = c.created_types.borrow();
            match created.get("/Demangler", "Color") {
                Some(NamedTypeDefinition::Enum { length, values, .. }) => {
                    assert_eq!(*length, expected, "{declared:?}");
                    assert!(values.is_empty());
                }
                other => panic!("{other:?}"),
            }
        }
        // `long` is the program's long
        let c = DemangledTypeContext::new(NamedTypeStore::new(), 8, 8);
        let mut e = dt("Wide");
        e.set_enum();
        e.set_enum_type(Some("long".into()));
        e.get_data_type(&c);
        assert!(matches!(c.created_types.borrow().get("/Demangler", "Wide"), Some(NamedTypeDefinition::Enum { length: 8, .. })));
    }

    #[test]
    fn a_resolved_enum_is_in_the_program_with_its_size_and_the_programs_own_enum_is_kept() {
        let (program, _) = crate::program::database::program_db::tests::test_program();
        let c = ctx();
        let mut e = dt("Small");
        e.set_enum();
        e.set_enum_type(Some("short".into()));
        DemangledDataType::resolve_into_program(&program, &e.get_data_type(&c), &c);
        assert_eq!(
            program.named_type_definitions().get("/Demangler", "Small"),
            Some(&NamedTypeDefinition::Enum { length: 2, signed: false, values: Vec::new() })
        );
        // a program enum of the name is the type, and no new one is made
        let mut named = NamedTypeStore::new();
        named.insert(
            "/",
            "Mode",
            NamedTypeDefinition::Enum { length: 4, signed: false, values: vec![("A".into(), 0)] },
        );
        let c = DemangledTypeContext::new(named, 8, 8);
        let mut e = dt("Mode");
        e.set_enum();
        let sig = e.get_data_type(&c);
        assert_eq!(sig, SignatureDataType::Named { kind: NamedTypeKind::Enum, category: "/".into(), name: "Mode".into() });
        assert!(c.created_types.borrow().is_empty());
    }

    #[test]
    fn arrays_const_and_volatile_do_not_change_the_data_type() {
        let c = ctx();
        let mut a = dt("int");
        a.set_array(3);
        a.set_const();
        a.set_volatile();
        assert_eq!(a.get_data_type(&c), SignatureDataType::BuiltIn("int".into()));
        assert_eq!(a.get_signature(), "int const volatile[][][]");
        let mut p = dt("int");
        p.set_reference();
        assert_eq!(p.get_data_type(&c), pointer_to(SignatureDataType::BuiltIn("int".into())));
        let mut rr = dt("int");
        rr.set_r_value_reference();
        assert_eq!(rr.get_data_type(&c), pointer_to(SignatureDataType::BuiltIn("int".into())));
    }

    #[test]
    fn a_template_type_is_found_by_its_name_and_made_in_the_demangler_category_otherwise() {
        let c = ctx();
        let mut t = dt("vector<int>");
        t.set_is_template();
        assert!(t.is_template());
        t.set_class();
        assert_eq!(
            t.get_data_type(&c),
            SignatureDataType::Named {
                kind: NamedTypeKind::Structure,
                category: "/Demangler".into(),
                name: "vector<int>".into()
            }
        );
        let mut named = NamedTypeStore::new();
        named.insert(
            "/",
            "vector<int>",
            NamedTypeDefinition::Structure(crate::program::model::data::function_definition_value::CompositeValue {
                length: 12,
                alignment: 4,
                components: Vec::new(),
            }),
        );
        let c = DemangledTypeContext::new(named, 8, 8);
        let mut t = dt("vector<int>");
        t.set_class();
        assert_eq!(
            t.get_data_type(&c),
            SignatureDataType::Named { kind: NamedTypeKind::Structure, category: "/".into(), name: "vector<int>".into() }
        );
    }

    #[test]
    fn a_type_in_a_namespace_is_found_only_in_the_category_of_that_namespace() {
        // `findDataType`: with no namespace the root category wins; with one, only a type whose
        // category ends in the namespace's names is found
        let mut named = NamedTypeStore::new();
        named.insert("/", "Thing", NamedTypeDefinition::Typedef { target: SignatureDataType::Default, length: 1 });
        let c = DemangledTypeContext::new(named, 8, 8);
        assert!(DemangledDataType::find_data_type(&c, None, "Thing").is_some());
        let ns = DemangledType::new("m", "o", "geo");
        assert!(DemangledDataType::find_data_type(&c, Some(&ns), "Thing").is_none());
        assert!(DemangledDataType::find_data_type(&c, None, "Missing").is_none());

        // a function definition in /a/geo: found for a::geo, not for another namespace
        let mut named = NamedTypeStore::new();
        named.insert("/a/geo", "f", NamedTypeDefinition::FunctionDefinition(definition_named("f", "/a/geo")));
        let c = DemangledTypeContext::new(named, 8, 8);
        let mut geo = DemangledType::new("m", "o", "geo");
        geo.set_namespace(Some(Box::new(DemangledType::new("m", "o", "a"))));
        assert!(DemangledDataType::find_data_type(&c, Some(&geo), "f").is_some());
        assert!(DemangledDataType::find_data_type(&c, Some(&DemangledType::new("m", "o", "other")), "f").is_none());
        // without a namespace any category will do
        assert!(DemangledDataType::find_data_type(&c, None, "f").is_some());

        // a type with a namespace the program has no type for is made in that category
        let mut t = dt("Thing");
        t.set_namespace(Some(Box::new(DemangledType::new("m", "o", "geo"))));
        let mut named = NamedTypeStore::new();
        named.insert("/", "Thing", NamedTypeDefinition::Typedef { target: SignatureDataType::Default, length: 1 });
        let c = DemangledTypeContext::new(named, 8, 8);
        assert_eq!(
            t.get_data_type(&c),
            SignatureDataType::Named { kind: NamedTypeKind::Typedef, category: "/Demangler/geo".into(), name: "Thing".into() }
        );
    }

    fn in_namespace(name: &str, namespace: &str) -> DemangledDataType {
        let mut t = dt(name);
        t.set_namespace(Some(Box::new(DemangledType::new("m", "o", namespace))));
        t
    }

    fn context_of(program: &crate::program::database::program_db::ProgramDB) -> DemangledTypeContext {
        DemangledTypeContext::new((*program.named_type_definitions()).clone(), 8, 8)
    }

    fn empty_structure() -> NamedTypeDefinition {
        NamedTypeDefinition::Structure(crate::program::model::data::function_definition_value::CompositeValue {
            length: 0,
            alignment: 1,
            components: Vec::new(),
        })
    }

    /// `findDataType` sees the category of every stored type, not of a function definition only.
    #[test]
    fn find_data_type_reads_the_category_of_every_stored_type() {
        let mut named = NamedTypeStore::new();
        named.insert("/Demangler/geo", "Rect", empty_structure());
        named.insert("/Demangler/geo", "Mode", NamedTypeDefinition::Enum { length: 2, signed: false, values: Vec::new() });
        named.insert("/Demangler/geo", "Alias", NamedTypeDefinition::Typedef { target: SignatureDataType::Default, length: 1 });
        named.insert("/Demangler/geo", "Either", NamedTypeDefinition::Union(crate::program::model::data::function_definition_value::CompositeValue {
            length: 0,
            alignment: 1,
            components: Vec::new(),
        }));
        let c = DemangledTypeContext::new(named, 8, 8);
        let geo = DemangledType::new("m", "o", "geo");
        let other = DemangledType::new("m", "o", "other");
        for (name, kind) in [
            ("Rect", NamedTypeKind::Structure),
            ("Mode", NamedTypeKind::Enum),
            ("Alias", NamedTypeKind::Typedef),
            ("Either", NamedTypeKind::Union),
        ] {
            let found = SignatureDataType::Named { kind, category: "/Demangler/geo".into(), name: name.into() };
            // with the namespace the category ends in, and with none (any category will do)
            assert_eq!(DemangledDataType::find_data_type(&c, Some(&geo), name), Some(found.clone()), "{name}");
            assert_eq!(DemangledDataType::find_data_type(&c, None, name), Some(found), "{name}");
            // another namespace finds nothing
            assert_eq!(DemangledDataType::find_data_type(&c, Some(&other), name), None, "{name}");
        }
    }

    /// A `/Demangler/...` type an earlier resolve put into the program is found by the next
    /// lookup, where it used to be recreated (a type of the program was taken to be in the root
    /// category, which a namespaced lookup never matches).
    #[test]
    fn a_demangler_type_of_an_earlier_resolve_is_found_not_recreated() {
        let (program, _) = crate::program::database::program_db::tests::test_program();
        let c = ctx();

        // an enum of two bytes, made and resolved once
        let mut mode = in_namespace("Mode", "geo");
        mode.set_enum();
        mode.set_enum_type(Some("short".into()));
        let first = mode.get_data_type(&c);
        assert_eq!(c.created_types.borrow().len(), 1);
        DemangledDataType::resolve_into_program(&program, &first, &c);

        // the next context is the program's types: the enum is found in its category, so nothing
        // is created for the resolve to put in again
        let c = context_of(&program);
        let again = mode.get_data_type(&c);
        assert_eq!(again, first);
        assert!(c.created_types.borrow().is_empty());

        // a placeholder structure the same way
        let mut rect = in_namespace("Rect", "geo");
        rect.set_struct();
        let first = rect.get_data_type(&c);
        DemangledDataType::resolve_into_program(&program, &first, &c);
        let c = context_of(&program);
        assert_eq!(
            DemangledDataType::find_data_type(&c, rect.ty.namespace.as_deref(), "Rect"),
            Some(SignatureDataType::Named {
                kind: NamedTypeKind::Structure,
                category: "/Demangler/geo".into(),
                name: "Rect".into()
            })
        );
        assert_eq!(rect.get_data_type(&c), first);
        assert_eq!(program.named_type_definitions().find_data_types("Rect").len(), 1);

        // an undefined typedef, not pointed to: found as that typedef
        let thing = in_namespace("Thing", "geo");
        let first = thing.get_data_type(&c);
        DemangledDataType::resolve_into_program(&program, &first, &c);
        let c = context_of(&program);
        assert_eq!(thing.get_data_type(&c), first);
        assert!(program.named_type_definitions().contains("/Demangler/geo", "Thing"));
    }

    /// The same name in two categories is two types: a bare name finds the root one, a namespace
    /// finds the one in its category, and resolving into a third category adds a third.
    #[test]
    fn the_same_name_in_two_categories_is_two_types() {
        let (program, _) = crate::program::database::program_db::tests::test_program();
        let mut root = NamedTypeStore::new();
        root.insert(
            "/",
            "Widget",
            NamedTypeDefinition::Structure(crate::program::model::data::function_definition_value::CompositeValue {
                length: 16,
                alignment: 4,
                components: Vec::new(),
            }),
        );
        for (category, name, definition) in root.iter() {
            program.set_named_type_definition(category, name, definition.clone());
        }
        program.set_named_type_definition("/Demangler/ui", "Widget", empty_structure());

        let c = context_of(&program);
        let named = |category: &str| SignatureDataType::Named {
            kind: NamedTypeKind::Structure,
            category: category.into(),
            name: "Widget".into(),
        };
        let ui = DemangledType::new("m", "o", "ui");
        assert_eq!(DemangledDataType::find_data_type(&c, None, "Widget"), Some(named("/")));
        assert_eq!(DemangledDataType::find_data_type(&c, Some(&ui), "Widget"), Some(named("/Demangler/ui")));

        // by value or pointed to, a class of each namespace is the type of its own category
        let mut bare = dt("Widget");
        bare.set_class();
        assert_eq!(bare.get_data_type(&c), named("/"));
        let mut in_ui = in_namespace("Widget", "ui");
        in_ui.set_class();
        assert_eq!(in_ui.get_data_type(&c), named("/Demangler/ui"));
        assert!(c.created_types.borrow().is_empty());

        // a class of a namespace without one is made there and resolved beside the others
        let mut in_net = in_namespace("Widget", "net");
        in_net.set_class();
        let made = in_net.get_data_type(&c);
        assert_eq!(made, named("/Demangler/net"));
        DemangledDataType::resolve_into_program(&program, &made, &c);
        let stored = program.named_type_definitions();
        let categories: Vec<&str> = stored.find_data_types("Widget").iter().map(|(category, _)| category.as_str()).collect();
        assert_eq!(categories, ["/", "/Demangler/net", "/Demangler/ui"]);
        assert!(matches!(stored.get("/", "Widget"), Some(NamedTypeDefinition::Structure(v)) if v.length == 16));
    }

    /// `GnuDemanglerParserTest.testGetDataType_LongLong`: a `long long` converts with no program.
    #[test]
    fn a_long_long_converts_without_a_program_type_store() {
        let sig = DemangledDataType::new("fake", "fake", LONG_LONG).get_data_type(&DemangledTypeContext::default());
        assert_eq!(sig, SignatureDataType::BuiltIn("longlong".into()));
        let mut unsigned = DemangledDataType::new("fake", "fake", LONG_LONG);
        unsigned.set_unsigned();
        assert_eq!(unsigned.get_data_type(&DemangledTypeContext::default()), SignatureDataType::BuiltIn("ulonglong".into()));
    }

    /// `GnuDemanglerTest.testUseStandardReplacements2`: the parameter `std::__cxx11::string` of
    /// `Greeter::greet` is an empty placeholder structure in `/Demangler/std/__cxx11`; with the
    /// replacement off, the parameter `std::__cxx11::basic_string<...>` is an undefined typedef
    /// of the name `basic_string` there.
    #[test]
    fn the_standard_string_parameter_of_the_gnu_demangler_test_is_made_in_the_demangler_category() {
        fn in_cxx11(name: &str) -> DemangledDataType {
            let mut cxx11 = DemangledType::new("m", "o", "__cxx11");
            cxx11.set_namespace(Some(Box::new(DemangledType::new("m", "o", "std"))));
            let mut t = dt(name);
            t.set_namespace(Some(Box::new(cxx11)));
            t
        }
        let (program, _) = crate::program::database::program_db::tests::test_program();
        let c = ctx();

        let string = in_cxx11("string");
        assert_eq!(string.get_signature(), "std::__cxx11::string");
        let sig = string.get_data_type(&c);
        assert_eq!(
            sig,
            SignatureDataType::Named {
                kind: NamedTypeKind::Structure,
                category: "/Demangler/std/__cxx11".into(),
                name: "string".into()
            }
        );
        // `dt.isNotYetDefined()`, `Structure string { } Length: 0 Alignment: 1`
        DemangledDataType::resolve_into_program(&program, &sig, &c);
        assert_eq!(
            program.named_type_definitions().get("/Demangler/std/__cxx11", "string"),
            Some(&NamedTypeDefinition::Structure(
                crate::program::model::data::function_definition_value::CompositeValue {
                    length: 0,
                    alignment: 1,
                    components: Vec::new()
                }
            ))
        );

        let mut basic_string = in_cxx11("basic_string");
        let mut template = DemangledTemplate::new();
        template.add_parameter(dt("char"));
        basic_string.set_template(Some(template));
        assert_eq!(basic_string.get_signature(), "std::__cxx11::basic_string<char>");
        assert_eq!(
            basic_string.get_data_type(&c),
            SignatureDataType::Named {
                kind: NamedTypeKind::Typedef,
                category: "/Demangler/std/__cxx11".into(),
                name: "basic_string".into()
            }
        );
    }

    #[test]
    fn primitive_detection_excludes_decorated_types() {
        assert!(dt("int").is_primitive());
        let mut p = dt("int");
        p.increment_pointer_levels();
        assert!(!p.is_primitive());
        assert!(!dt("Foo").is_primitive());
        assert!(dt("void").is_void());
    }
}
