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
//!   `/Demangler/<namespace>` (a placeholder structure, an undefined typedef, an enum), as in the
//!   release; the program's type store is not given an object for it.
//! * The data type of a function pointer is a pointer to nothing (`pointer`): the release builds
//!   an anonymous `FunctionDefinitionDataType` in `/Demangler/!_anon_funcs_`, which this crate's
//!   signatures cannot name without a definition.

use std::collections::HashMap;

use crate::demangler::demangled::Demangled;
use crate::demangler::demangled_function_pointer::DemangledFunctionPointer;
use crate::demangler::demangled_template::DemangledTemplate;
use crate::demangler::demangled_type::DemangledType;
use crate::program::model::data::function_definition_value::{
    NamedTypeDefinition, NamedTypeKind, SignatureDataType,
};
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


/// `DemangledDataType.PRIMITIVES`.
pub const PRIMITIVES: [&str; 18] = [
    VOID, BOOL, CHAR, WCHAR_T, WCHAR16, WCHAR32, CHAR8_T, SHORT, INT, INT0_T, LONG, LONG_LONG, FLOAT, FLOAT2,
    DOUBLE, INT128, FLOAT128, LONG_DOUBLE,
];

/// What a demangled type needs of its program to become a [`SignatureDataType`]: the named
/// types the program's data type store holds and the sizes of its data organization.
#[derive(Debug, Clone, Default)]
pub struct DemangledTypeContext {
    /// The program's named types (`DataTypeManager.findDataTypes`).
    pub named_types: HashMap<String, NamedTypeDefinition>,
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
}

impl DemangledTypeContext {
    /// The context of a 64-bit program with the `int` of 4 bytes and the `long` of
    /// `long_size` bytes.
    pub fn new(named_types: HashMap<String, NamedTypeDefinition>, pointer_size: i32, long_size: i32) -> Self {
        DemangledTypeContext { named_types, pointer_size, integer_size: 4, char_size: 1, short_size: 2, long_size }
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
        let mut dt = DemangledDataType::new(function.get_mangled_string(), function.get_original_demangled(), "FuncDef0");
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
        self.is_lvalue_reference = true;
        // Cannot be both
        self.is_rvalue_reference = false;
    }

    /// rvalue reference; C++11. Mirrors `setRValueReference()`.
    pub fn set_r_value_reference(&mut self) {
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
        self.pointer_levels > 0
    }

    /// Mirrors `isPointer64()`.
    pub fn is_pointer64(&self) -> bool {
        self.is_pointer64
    }

    /// Mirrors `isReference()`.
    pub fn is_reference(&self) -> bool {
        self.is_lvalue_reference || self.is_rvalue_reference
    }

    /// Mirrors `isLValueReference()`.
    pub fn is_l_value_reference(&self) -> bool {
        self.is_lvalue_reference
    }

    /// Mirrors `isRValueReference()`.
    pub fn is_r_value_reference(&self) -> bool {
        self.is_rvalue_reference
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
            && !self.is_pointer64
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
        if self.function.is_some() {
            // a pointer to a function definition: see the module docs
            return self.add_pointers(SignatureDataType::Pointer { target: None, length: ctx.pointer_size }, ctx);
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
                    // the size of the enum (the size of its declared type, else of an integer)
                    // is not held by the name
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
                if program.named_type_definitions().contains_key(name) {
                    return;
                }
                if let Some((base, length)) = Self::built_in_typedef_base(name) {
                    program.set_named_type_definition(
                        name,
                        NamedTypeDefinition::Typedef { target: SignatureDataType::BuiltIn(base.to_string()), length },
                    );
                }
            }
            SignatureDataType::Named { kind, category, name } if category.starts_with("/Demangler") => {
                if program.named_type_definitions().contains_key(name) {
                    return;
                }
                let definition = match kind {
                    NamedTypeKind::Structure => {
                        NamedTypeDefinition::Structure(CompositeValue { length: 0, alignment: 1, components: Vec::new() })
                    }
                    NamedTypeKind::Union => {
                        NamedTypeDefinition::Union(CompositeValue { length: 0, alignment: 1, components: Vec::new() })
                    }
                    NamedTypeKind::Enum => {
                        NamedTypeDefinition::Enum { length: ctx.integer_size, signed: false, values: Vec::new() }
                    }
                    NamedTypeKind::Typedef => NamedTypeDefinition::Typedef { target: SignatureDataType::Default, length: 1 },
                    NamedTypeKind::FunctionDefinition => return,
                };
                program.set_named_type_definition(name, definition);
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

    fn add_pointers(&self, mut dt: SignatureDataType, ctx: &DemangledTypeContext) -> SignatureDataType {
        let pointer_size = if ctx.pointer_size > 0 { ctx.pointer_size } else { 8 };
        for _ in 0..self.pointer_levels {
            dt = SignatureDataType::Pointer { target: Some(Box::new(dt)), length: pointer_size };
        }
        if self.is_lvalue_reference || self.is_rvalue_reference {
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
                SignatureDataType::Named { kind: NamedTypeKind::Typedef, name, .. } => {
                    match ctx.named_types.get(name) {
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
    /// has no namespace, otherwise the one whose category matches the namespace. The program
    /// holds its named types by name, so the first one of the name is the answer.
    ///
    /// Mirrors `findDataType(DataTypeManager, Demangled, String)`.
    pub fn find_data_type(
        ctx: &DemangledTypeContext,
        _namespace: Option<&dyn Demangled>,
        dt_name: &str,
    ) -> Option<SignatureDataType> {
        let (kind, category) = match ctx.named_types.get(dt_name)? {
            NamedTypeDefinition::Typedef { .. } => (NamedTypeKind::Typedef, String::new()),
            NamedTypeDefinition::FunctionDefinition(definition) => {
                (NamedTypeKind::FunctionDefinition, definition.category.clone())
            }
            NamedTypeDefinition::Structure(_) => (NamedTypeKind::Structure, String::new()),
            NamedTypeDefinition::Union(_) => (NamedTypeKind::Union, String::new()),
            NamedTypeDefinition::Enum { .. } => (NamedTypeKind::Enum, String::new()),
        };
        Some(SignatureDataType::Named { kind, category, name: dt_name.to_string() })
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

    fn dt(name: &str) -> DemangledDataType {
        DemangledDataType::new("m", "o", name)
    }

    fn ctx() -> DemangledTypeContext {
        DemangledTypeContext::new(HashMap::new(), 8, 8)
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
            named.get("__uint64"),
            Some(&NamedTypeDefinition::Typedef { target: SignatureDataType::BuiltIn("uint64_t".into()), length: 8 })
        );
        assert_eq!(
            named.get("__int8"),
            Some(&NamedTypeDefinition::Typedef { target: SignatureDataType::BuiltIn("int8_t".into()), length: 1 })
        );
        assert_eq!(
            named.get("__float128"),
            Some(&NamedTypeDefinition::Typedef { target: SignatureDataType::BuiltIn("float16".into()), length: 16 })
        );
        // a pointer to it resolves the typedef it points at
        let (program, _) = crate::program::database::program_db::tests::test_program();
        let mut p = dt("__int32");
        p.set_unsigned();
        p.increment_pointer_levels();
        DemangledDataType::resolve_into_program(&program, &p.get_data_type(&c), &c);
        assert!(program.named_type_definitions().contains_key("__uint32"));
        // a definition the program already has is kept
        let own = NamedTypeDefinition::Typedef { target: SignatureDataType::BuiltIn("ulong".into()), length: 8 };
        program.set_named_type_definition("__uint64", own.clone());
        DemangledDataType::resolve_into_program(&program, &sig, &c);
        assert_eq!(program.named_type_definitions().get("__uint64"), Some(&own));
    }

    #[test]
    fn the_programs_own_types_win_over_placeholders() {
        let mut named = HashMap::new();
        named.insert(
            "size_t".to_string(),
            NamedTypeDefinition::Typedef { target: SignatureDataType::BuiltIn("ulong".into()), length: 8 },
        );
        let c = DemangledTypeContext::new(named, 8, 8);
        assert_eq!(
            dt("size_t").get_data_type(&c),
            SignatureDataType::Named { kind: NamedTypeKind::Typedef, category: String::new(), name: "size_t".into() }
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
