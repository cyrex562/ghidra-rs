//! Port of `ghidra.app.util.demangler.DemangledFunctionReference`.
//!
//! The Java class is a concrete subclass of `AbstractDemangledFunctionDefinitionDataType` that
//! differs from `DemangledFunctionPointer` only in `getTypeString()` (`"&"`); it is therefore the
//! [`FunctionDefinitionKind::Reference`] of [`DemangledFunctionPointer`], not a type of its own.

use crate::demangler::demangled_function_pointer::{DemangledFunctionPointer, FunctionDefinitionKind};

/// A demangled function reference. Mirrors `DemangledFunctionReference`.
pub type DemangledFunctionReference = DemangledFunctionPointer;

/// Mirrors `DemangledFunctionReference(String mangled, String originalDemangled)`.
pub fn new(mangled: impl Into<String>, original_demangled: impl Into<String>) -> DemangledFunctionReference {
    DemangledFunctionPointer::new_reference(mangled, original_demangled)
}

/// Whether `function` is a function reference (`instanceof DemangledFunctionReference`).
pub fn is_function_reference(function: &DemangledFunctionPointer) -> bool {
    function.kind() == FunctionDefinitionKind::Reference
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::demangler::demangled::Demangled;
    use crate::demangler::seam_stubs::DemangledDataType as DataTypeSeam;

    struct Named(&'static str);
    impl DataTypeSeam for Named {
        fn get_signature(&self) -> String {
            self.0.to_string()
        }
    }

    #[test]
    fn the_type_string_is_an_ampersand_and_there_is_no_pointer_level() {
        let r = new("m", "o");
        assert_eq!(r.get_type_string(), "&");
        assert_eq!(r.get_pointer_levels(), 0);
        assert!(is_function_reference(&r));
        assert!(!is_function_reference(&DemangledFunctionPointer::new("m", "o")));
    }

    #[test]
    fn parentheses_are_always_added() {
        let mut r = new("m", "o");
        r.set_display_default_function_pointer_syntax(false);
        assert_eq!(r.add_function_pointer_parens("&"), "(&)");
    }

    #[test]
    fn a_reference_signature_has_the_reference_between_parentheses() {
        let mut r = new("m", "o");
        r.set_return_type(Box::new(Named("int")));
        r.set_calling_convention("__cdecl");
        r.add_parameter(Box::new(Named("char")));
        r.increment_pointer_levels();
        assert_eq!(Demangled::get_signature(&r), "int (__cdecl &)(char)");
    }
}
