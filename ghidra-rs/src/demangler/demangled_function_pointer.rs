//! Port of `ghidra.app.util.demangler.DemangledFunctionPointer`.
//!
//! A concrete data type representing a demangled function pointer.
//!
//! Java: `class DemangledFunctionPointer extends AbstractDemangledFunctionDefinitionDataType`,
//! which itself `extends DemangledDataType extends DemangledType`. This port composes BOTH
//! bases as fields -- `base: DemangledType` (already ported) and
//! `abstract_base: AbstractDemangledFunctionDefinitionDataTypeBase` -- rather than inheriting
//! from `DemangledDataType`; a [`DemangledDataType`] wraps a function pointer when it is one
//! (`DemangledDataType::from_function_pointer`).

use crate::demangler::abstract_demangled_function_definition_data_type::{
    next_default_name, AbstractDemangledFunctionDefinitionDataTypeBase,
};
use crate::demangler::demangled::Demangled;
use crate::demangler::demangled_type::DemangledType;
use crate::demangler::demangled_data_type::DemangledDataType;

/// Which of the three concrete subclasses of `AbstractDemangledFunctionDefinitionDataType` a
/// [`DemangledFunctionPointer`] stands for. `DemangledFunctionPointer`,
/// `DemangledFunctionReference` and `DemangledFunctionIndirect` differ only in the string
/// `getTypeString()` answers and in `addFunctionPointerParens`, so they are one struct with this
/// tag (see [`crate::demangler::demangled_function_reference`] and
/// [`crate::demangler::demangled_function_indirect`] for the constructors named after the Java
/// classes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FunctionDefinitionKind {
    /// `DemangledFunctionPointer`: `*`, parentheses unless the display flag is off.
    Pointer,
    /// `DemangledFunctionReference`: `&`, always parenthesised.
    Reference,
    /// `DemangledFunctionIndirect`: no type string and no parentheses.
    Indirect,
}

/// A concrete demangled function pointer.
///
/// Port of `ghidra.app.util.demangler.DemangledFunctionPointer`. This type represents a
/// function pointer and extends the abstract function definition type.
///
/// The key difference between a function pointer and other function references is the handling
/// of display syntax: function pointers can conditionally display or hide the `(*)` syntax when
/// there is no function name.
pub struct DemangledFunctionPointer {
    /// The underlying demangled type state
    base: DemangledType,
    /// Shared `AbstractDemangledFunctionDefinitionDataType` state (return type, calling
    /// convention, parameters, pointer levels, ...).
    abstract_base: AbstractDemangledFunctionDefinitionDataTypeBase,
    /// Whether to display the `(*)` syntax for function pointers without a name
    display_function_pointer_syntax: bool,
    kind: FunctionDefinitionKind,
}

impl DemangledFunctionPointer {
    /// Creates a new demangled function pointer.
    ///
    /// Mirrors `DemangledFunctionPointer(String mangled, String originalDemangled)`.
    /// Initializes with default display syntax enabled and increments pointer levels by 1
    /// (since a function pointer is 1 level by default).
    pub fn new(mangled: impl Into<String>, original_demangled: impl Into<String>) -> Self {
        let base = DemangledType::new(mangled, original_demangled, &next_default_name());
        let mut abstract_base = AbstractDemangledFunctionDefinitionDataTypeBase::new();
        abstract_base.increment_pointer_levels();
        Self {
            base,
            abstract_base,
            display_function_pointer_syntax: true,
            kind: FunctionDefinitionKind::Pointer,
        }
    }

    /// `DemangledFunctionReference(String mangled, String originalDemangled)`: the base
    /// constructor only, so no pointer level is added.
    pub fn new_reference(mangled: impl Into<String>, original_demangled: impl Into<String>) -> Self {
        Self::new_without_pointer_level(mangled, original_demangled, FunctionDefinitionKind::Reference)
    }

    /// `DemangledFunctionIndirect(String mangled, String originalDemangled)`: the base
    /// constructor only, so no pointer level is added.
    pub fn new_indirect(mangled: impl Into<String>, original_demangled: impl Into<String>) -> Self {
        Self::new_without_pointer_level(mangled, original_demangled, FunctionDefinitionKind::Indirect)
    }

    fn new_without_pointer_level(
        mangled: impl Into<String>,
        original_demangled: impl Into<String>,
        kind: FunctionDefinitionKind,
    ) -> Self {
        Self {
            base: DemangledType::new(mangled, original_demangled, &next_default_name()),
            abstract_base: AbstractDemangledFunctionDefinitionDataTypeBase::new(),
            display_function_pointer_syntax: true,
            kind,
        }
    }

    /// Which Java subclass this is.
    pub fn kind(&self) -> FunctionDefinitionKind {
        self.kind
    }

    /// Sets whether to display the default function pointer syntax `(*)`
    /// when there is no function name.
    ///
    /// Mirrors `setDisplayDefaultFunctionPointerSyntax(boolean)`.
    pub fn set_display_default_function_pointer_syntax(&mut self, display: bool) {
        self.display_function_pointer_syntax = display;
    }

    /// Returns whether the default function pointer syntax `(*)` is displayed
    /// when there is no function name.
    pub fn get_display_function_pointer_syntax(&self) -> bool {
        self.display_function_pointer_syntax
    }

    /// Returns the type string for this function pointer, which is `*`.
    ///
    /// Mirrors the overridden `getTypeString()` method.
    pub fn get_type_string(&self) -> &str {
        match self.kind {
            FunctionDefinitionKind::Pointer => "*",
            FunctionDefinitionKind::Reference => "&",
            FunctionDefinitionKind::Indirect => "",
        }
    }

    /// Adds function pointer parens to the signature string buffer based on the display flag.
    ///
    /// Mirrors the overridden `addFunctionPointerParens(StringBuilder, String)` method.
    /// If `display_function_pointer_syntax` is false, nothing is added at all (the function
    /// reads like a function, with no `*`); an indirect function adds the string unchanged;
    /// otherwise the string is wrapped in parentheses: `(s)`.
    pub fn add_function_pointer_parens(&self, s: &str) -> String {
        match self.kind {
            FunctionDefinitionKind::Pointer if !self.display_function_pointer_syntax => String::new(),
            FunctionDefinitionKind::Indirect => s.to_string(),
            _ => format!("({})", s),
        }
    }

    /// Returns a reference to the underlying DemangledType.
    pub fn base(&self) -> &DemangledType {
        &self.base
    }

    /// Returns a mutable reference to the underlying DemangledType.
    pub fn base_mut(&mut self) -> &mut DemangledType {
        &mut self.base
    }

    /// Mirrors the inherited `setReturnType(DemangledDataType)`.
    pub fn set_return_type(&mut self, return_type: DemangledDataType) {
        self.abstract_base.set_return_type(return_type);
    }

    /// Mirrors the inherited `getReturnType()`.
    pub fn get_return_type(&self) -> Option<&DemangledDataType> {
        self.abstract_base.get_return_type()
    }

    /// Mirrors the inherited `setCallingConvention(String)`.
    pub fn set_calling_convention(&mut self, calling_convention: impl Into<String>) {
        self.abstract_base.set_calling_convention(calling_convention);
    }

    /// Mirrors the inherited `getCallingConvention()`.
    pub fn get_calling_convention(&self) -> Option<&str> {
        self.abstract_base.get_calling_convention()
    }

    /// Mirrors the inherited `addParameter(DemangledDataType)`.
    pub fn add_parameter(&mut self, parameter: DemangledDataType) {
        self.abstract_base.add_parameter(parameter);
    }

    /// Mirrors the inherited `getParameters()`.
    pub fn get_parameters(&self) -> &[DemangledDataType] {
        self.abstract_base.get_parameters()
    }

    /// Mirrors the inherited `getPointerLevels()`.
    pub fn get_pointer_levels(&self) -> i32 {
        self.abstract_base.get_pointer_levels()
    }

    /// Mirrors the inherited `incrementPointerLevels()`.
    pub fn increment_pointer_levels(&mut self) {
        self.abstract_base.increment_pointer_levels();
    }

    /// Mirrors the inherited `setModifier(String)`.
    pub fn set_modifier(&mut self, modifier: impl Into<String>) {
        self.abstract_base.set_modifier(modifier);
    }

    /// Mirrors the inherited `isConst()`.
    pub fn is_const(&self) -> bool {
        self.base.is_const()
    }

    /// Mirrors the inherited `isVolatile()`.
    pub fn is_volatile(&self) -> bool {
        self.base.is_volatile()
    }

    /// Mirrors the inherited `isPointer64()`.
    pub fn is_pointer64(&self) -> bool {
        self.abstract_base.is_pointer64()
    }

    /// Mirrors the inherited `setConst()`.
    pub fn set_const(&mut self) {
        self.base.set_const();
    }

    /// Mirrors the inherited `setVolatile()`.
    pub fn set_volatile(&mut self) {
        self.base.set_volatile();
    }

    /// Mirrors the inherited `setPointer64()`.
    pub fn set_pointer64(&mut self) {
        self.abstract_base.set_pointer64();
    }

    /// Mirrors the inherited `isLValueReference()`.
    pub fn is_l_value_reference(&self) -> bool {
        self.abstract_base.is_lvalue_reference()
    }

    /// Mirrors the inherited `isRValueReference()`.
    pub fn is_r_value_reference(&self) -> bool {
        self.abstract_base.is_rvalue_reference()
    }

    /// Mirrors the inherited `isReference()`.
    pub fn is_reference(&self) -> bool {
        self.abstract_base.is_reference()
    }

    /// Mirrors the inherited `setLValueReference()`.
    pub fn set_l_value_reference(&mut self) {
        self.abstract_base.set_lvalue_reference();
    }

    /// Mirrors the inherited `setRValueReference()`.
    pub fn set_r_value_reference(&mut self) {
        self.abstract_base.set_rvalue_reference();
    }

    /// Mirrors the inherited `setTrailingPointer64()`.
    pub fn set_trailing_pointer64(&mut self) {
        self.abstract_base.set_trailing_pointer64();
    }

    /// Mirrors the inherited `setTrailingRestrict()`.
    pub fn set_trailing_restrict(&mut self) {
        self.abstract_base.set_trailing_restrict();
    }

    /// Mirrors the inherited `setTrailingUnaligned()`.
    pub fn set_trailing_unaligned(&mut self) {
        self.abstract_base.set_trailing_unaligned();
    }
}

impl Demangled for DemangledFunctionPointer {
    fn get_mangled_string(&self) -> String {
        self.base.get_mangled_string()
    }

    fn get_original_demangled(&self) -> String {
        self.base.get_original_demangled()
    }

    fn get_name(&self) -> String {
        self.base.get_name()
    }

    fn set_name(&mut self, name: &str) {
        self.base.set_name(name);
    }

    fn get_demangled_name(&self) -> String {
        self.base.get_demangled_name()
    }

    fn get_namespace(&self) -> Option<&dyn Demangled> {
        self.base.get_namespace()
    }

    fn get_namespace_mut(&mut self) -> Option<&mut (dyn Demangled + 'static)> {
        self.base.get_namespace_mut()
    }

    fn set_namespace(&mut self, namespace: Option<Box<dyn Demangled>>) {
        self.base.set_namespace(namespace);
    }

    fn get_namespace_string(&self) -> String {
        self.base.get_namespace_string()
    }

    fn get_namespace_name(&self) -> String {
        self.base.get_namespace_name()
    }

    /// Mirrors `AbstractDemangledFunctionDefinitionDataType.getSignature()`, which overrides
    /// `DemangledType`'s default (name-only) signature with `toSignature(null)`.
    fn get_signature(&self) -> String {
        DemangledFunctionPointer::to_signature(self, None)
    }
}

impl DemangledFunctionPointer {
    /// Mirrors `AbstractDemangledFunctionDefinitionDataType.toSignature(String)`: the signature of
    /// this function type with `name` (if any) in the declarator.
    pub fn to_signature(&self, name: Option<&str>) -> String {
        self.abstract_base.to_signature(
            name,
            DemangledFunctionPointer::get_type_string(self),
            self.base.is_const(),
            self.base.is_volatile(),
            |s| self.add_function_pointer_parens(s),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(non_snake_case)]
    fn FakeDataType(name: &str) -> DemangledDataType {
        DemangledDataType::new("m", "o", name)
    }

    #[test]
    fn test_create_function_pointer() {
        let fp = DemangledFunctionPointer::new("_Z3fooPFvvE", "foo(void (*)(void))");
        assert_eq!(fp.get_mangled_string(), "_Z3fooPFvvE");
        assert_eq!(fp.get_display_function_pointer_syntax(), true);
        // A function pointer is 1 pointer level by default.
        assert_eq!(fp.get_pointer_levels(), 1);
    }

    #[test]
    fn test_set_display_syntax() {
        let mut fp = DemangledFunctionPointer::new("_Z3foo", "foo");
        fp.set_display_default_function_pointer_syntax(false);
        assert_eq!(fp.get_display_function_pointer_syntax(), false);
    }

    #[test]
    fn test_add_parens_enabled() {
        let fp = DemangledFunctionPointer::new("_Z3foo", "foo");
        assert_eq!(fp.get_type_string(), "*");
        assert_eq!(fp.add_function_pointer_parens("*"), "(*)")
    }

    #[test]
    fn test_add_parens_disabled() {
        let mut fp = DemangledFunctionPointer::new("_Z3foo", "foo");
        fp.set_display_default_function_pointer_syntax(false);
        // Java appends nothing: the type reads like a function, `void ()`
        assert_eq!(fp.add_function_pointer_parens("*"), "");
    }

    #[test]
    fn test_set_name() {
        let mut fp = DemangledFunctionPointer::new("_Z3foo", "foo");
        fp.set_name("my_func");
        assert_eq!(fp.get_name(), "my_func");
    }

    #[test]
    fn test_type_string() {
        let fp = DemangledFunctionPointer::new("_Z3foo", "foo");
        assert_eq!(fp.get_type_string(), "*");
    }

    #[test]
    fn get_signature_builds_full_function_pointer_signature() {
        // Mirrors `AbstractDemangledFunctionDefinitionDataType.getSignature()`, which is always
        // `toSignature(null)` -- the name (if any) plays no part in `getSignature()`.
        let mut fp = DemangledFunctionPointer::new("_Z3fooPFvvE", "foo(void (*)(void))");
        fp.set_name("myFunc");
        fp.set_return_type(FakeDataType("void"));
        fp.set_calling_convention("__cdecl");
        fp.add_parameter(FakeDataType("int"));

        let sig = Demangled::get_signature(&fp);
        assert_eq!(sig, "void (__cdecl *)(int)");

        // But `to_signature` (the explicit-name form) DOES honor an explicit name.
        let named = fp.to_signature(Some("myFunc"));
        assert_eq!(named, "void (__cdecl * myFunc)(int)");
    }

    #[test]
    fn get_signature_without_display_syntax_omits_parens() {
        let mut fp = DemangledFunctionPointer::new("_Z3foo", "foo");
        fp.set_return_type(FakeDataType("int"));
        fp.set_display_default_function_pointer_syntax(false);

        let sig = Demangled::get_signature(&fp);
        // Java (verified on the release classes): the type reads like a function, `int ()`
        assert_eq!(sig, "int ()");
    }
}
