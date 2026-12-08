//! Port of `ghidra.app.util.demangler.microsoft.MicrosoftMangledContext`.

use std::sync::Arc;

use crate::demangler::microsoft::microsoft_demangler_options::MicrosoftDemanglerOptions;
use crate::demangler::microsoft::ms_c_interpretation::MsCInterpretation;
use crate::program::model::address::Address;
use crate::program::model::listing::Program;

/// The context of a Microsoft demangling: the program, the [`MicrosoftDemanglerOptions`], the
/// mangled string and the address it was found at.
///
/// Java `extends MangledContext`; Rust has no struct inheritance, so this holds the same four
/// pieces, with [`MicrosoftDemanglerOptions`] in place of the base's plain `DemanglerOptions`.
///
/// Mirrors `MicrosoftMangledContext`.
pub struct MicrosoftMangledContext {
    program: Option<Arc<dyn Program>>,
    options: MicrosoftDemanglerOptions,
    mangled: String,
    address: Option<Address>,
}

impl MicrosoftMangledContext {
    /// Mirrors `MicrosoftMangledContext(Program, MicrosoftDemanglerOptions, String, Address)`.
    pub fn new(
        program: Option<Arc<dyn Program>>,
        options: MicrosoftDemanglerOptions,
        mangled: impl Into<String>,
        address: Option<Address>,
    ) -> Self {
        Self { program, options, mangled: mangled.into(), address }
    }

    /// Mirrors `getProgram()` (inherited from `MangledContext`).
    pub fn program(&self) -> Option<Arc<dyn Program>> {
        self.program.as_ref().map(Arc::clone)
    }

    /// Mirrors the covariant-return override `getOptions()`.
    pub fn options(&self) -> &MicrosoftDemanglerOptions {
        &self.options
    }

    /// Mirrors `getMangled()` (inherited from `MangledContext`).
    pub fn mangled(&self) -> &str {
        &self.mangled
    }

    /// Mirrors `getAddress()` (inherited from `MangledContext`).
    pub fn address(&self) -> Option<Address> {
        self.address.clone()
    }

    /// Mirrors `getArchitectureSize()`.
    pub fn architecture_size(&self) -> i32 {
        match &self.program {
            None => 0,
            Some(program) => program
                .get_address_factory()
                .and_then(|factory| factory.get_default_address_space())
                .map(|space| space.size())
                .unwrap_or(0),
        }
    }

    /// Mirrors the package-private `shouldInterpretAsFunction()`.
    pub fn should_interpret_as_function(&self) -> bool {
        match self.options.interpretation() {
            MsCInterpretation::Function => true,
            MsCInterpretation::NonFunction => false,
            MsCInterpretation::FunctionIfExists => self.get_existing_function(),
        }
    }

    /// Mirrors `getExistingFunction() != null`: whether the program has a function at the
    /// context's address. A program that keeps its functions in the database's store answers
    /// through that store.
    fn get_existing_function(&self) -> bool {
        let (Some(program), Some(address)) = (&self.program, &self.address) else {
            return false;
        };
        if let Some(functions) = program.get_function_manager() {
            return functions.get_function_at(address).is_some();
        }
        program.as_program_db().is_some_and(|db| db.function_name_at(address).is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::model::address::{AddressSpace, AddressSpaceType, DefaultAddressFactory};

    struct MockProgram {
        address_factory: Option<Arc<DefaultAddressFactory>>,
    }

    impl crate::framework::model::DomainObject for MockProgram {}

    impl Program for MockProgram {
        fn get_name(&self) -> String {
            "mock.bin".to_string()
        }
        fn get_language_id(&self) -> String {
            "mock_language".to_string()
        }
        fn get_executable_format(&self) -> String {
            "PE".to_string()
        }
        fn get_address_factory(&self) -> Option<Arc<dyn crate::program::model::address::AddressFactory>> {
            self.address_factory.clone().map(|f| f as Arc<dyn crate::program::model::address::AddressFactory>)
        }
    }

    fn context_with(interpretation: MsCInterpretation, program: bool) -> MicrosoftMangledContext {
        let mut options = MicrosoftDemanglerOptions::new();
        options.set_interpretation(interpretation);
        let program: Option<Arc<dyn Program>> = if program {
            let space = AddressSpace::new("ram", 32, 1, AddressSpaceType::Ram, 0);
            Some(Arc::new(MockProgram { address_factory: Some(Arc::new(DefaultAddressFactory::new(vec![space]))) }))
        } else {
            None
        };
        MicrosoftMangledContext::new(program, options, "?f@@YAXXZ", None)
    }

    #[test]
    fn function_and_non_function_interpretations_are_fixed() {
        assert!(context_with(MsCInterpretation::Function, false).should_interpret_as_function());
        assert!(!context_with(MsCInterpretation::NonFunction, true).should_interpret_as_function());
    }

    #[test]
    fn function_if_exists_needs_a_program_and_an_address() {
        assert!(!context_with(MsCInterpretation::FunctionIfExists, false).should_interpret_as_function());
        // a program but no address
        assert!(!context_with(MsCInterpretation::FunctionIfExists, true).should_interpret_as_function());
    }

    #[test]
    fn architecture_size_is_the_default_space_size_or_zero() {
        assert_eq!(context_with(MsCInterpretation::Function, false).architecture_size(), 0);
        assert_eq!(context_with(MsCInterpretation::Function, true).architecture_size(), 32);
    }

    #[test]
    fn accessors_return_what_was_given() {
        let c = context_with(MsCInterpretation::Function, false);
        assert_eq!(c.mangled(), "?f@@YAXXZ");
        assert!(c.address().is_none());
        assert!(c.program().is_none());
        assert_eq!(c.options().interpretation(), MsCInterpretation::Function);
    }
}
