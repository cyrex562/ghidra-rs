//! Port of `ghidra.app.util.demangler.DemangledFunctionIndirect`.
//!
//! A function indirect is similar to a function pointer or a function reference except that it
//! does not have the star (`*`) for a pointer or ampersand (`&`) for a reference, but is still an
//! indirect definition (not a regular function definition). It is prevalent in the Microsoft
//! model.
//!
//! The Java class is a concrete subclass of `AbstractDemangledFunctionDefinitionDataType` that
//! differs from `DemangledFunctionPointer` only in `getTypeString()` (empty) and in not
//! displaying pointer parentheses; it is therefore the [`FunctionDefinitionKind::Indirect`] of
//! [`DemangledFunctionPointer`], not a type of its own.

use crate::demangler::demangled_function_pointer::{DemangledFunctionPointer, FunctionDefinitionKind};

/// A demangled function indirect. Mirrors `DemangledFunctionIndirect`.
pub type DemangledFunctionIndirect = DemangledFunctionPointer;

/// Mirrors `DemangledFunctionIndirect(String mangled, String originalDemangled)`.
pub fn new(mangled: impl Into<String>, original_demangled: impl Into<String>) -> DemangledFunctionIndirect {
    DemangledFunctionPointer::new_indirect(mangled, original_demangled)
}

/// Whether `function` is a function indirect (`instanceof DemangledFunctionIndirect`).
pub fn is_function_indirect(function: &DemangledFunctionPointer) -> bool {
    function.kind() == FunctionDefinitionKind::Indirect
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
    fn the_type_string_is_empty_and_there_is_no_pointer_level() {
        let i = new("m", "o");
        assert_eq!(i.get_type_string(), "");
        assert_eq!(i.get_pointer_levels(), 0);
        assert!(is_function_indirect(&i));
        assert!(!is_function_indirect(&DemangledFunctionPointer::new("m", "o")));
    }

    #[test]
    fn no_parentheses_are_added() {
        let i = new("m", "o");
        assert_eq!(i.add_function_pointer_parens("__cdecl "), "__cdecl ");
    }

    #[test]
    fn an_indirect_signature_has_no_pointer_syntax() {
        let mut i = new("m", "o");
        i.set_return_type(Box::new(Named("int")));
        i.set_calling_convention("__cdecl");
        i.add_parameter(Box::new(Named("char")));
        i.increment_pointer_levels();
        assert_eq!(Demangled::get_signature(&i), "int __cdecl(char)");
    }
}
