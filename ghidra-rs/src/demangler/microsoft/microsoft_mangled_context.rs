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
///
/// A context holds its program as an `Arc<dyn Program>`; an analysis that holds the program
/// mutably cannot hand out such a handle, so it gives the context what the context reads from the
/// program ([`ProgramFacts`], see [`MicrosoftMangledContext::with_program_facts`]).
pub struct MicrosoftMangledContext {
    program: Option<Arc<dyn Program>>,
    options: MicrosoftDemanglerOptions,
    mangled: String,
    address: Option<Address>,
    facts: Option<ProgramFacts>,
}

/// What a [`MicrosoftMangledContext`] reads from its program: the size of the default address
/// space (`getArchitectureSize()`) and whether a function exists at the context's address
/// (`getExistingFunction() != null`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgramFacts {
    /// The size in bits of the program's default address space, 0 if it has none.
    pub architecture_size: i32,
    /// Whether the program has a function at the context's address.
    pub function_exists: bool,
}

impl ProgramFacts {
    /// Reads the facts of `program` for a context at `address`.
    pub fn of(program: &dyn Program, address: Option<&Address>) -> Self {
        let architecture_size = program
            .get_address_factory()
            .and_then(|factory| factory.get_default_address_space())
            .map(|space| space.size())
            .unwrap_or(0);
        let function_exists = address.is_some_and(|address| function_exists_at(program, address));
        ProgramFacts { architecture_size, function_exists }
    }
}

/// Whether the program has a function at `address`. A program that keeps its functions in the
/// database's store answers through that store.
fn function_exists_at(program: &dyn Program, address: &Address) -> bool {
    if let Some(functions) = program.get_function_manager() {
        return functions.get_function_at(address).is_some();
    }
    program.as_program_db().is_some_and(|db| db.function_name_at(address).is_some())
}

impl MicrosoftMangledContext {
    /// Mirrors `MicrosoftMangledContext(Program, MicrosoftDemanglerOptions, String, Address)`.
    pub fn new(
        program: Option<Arc<dyn Program>>,
        options: MicrosoftDemanglerOptions,
        mangled: impl Into<String>,
        address: Option<Address>,
    ) -> Self {
        Self { program, options, mangled: mangled.into(), address, facts: None }
    }

    /// A context over a program known by its [`ProgramFacts`] only (no program handle).
    pub fn with_program_facts(
        options: MicrosoftDemanglerOptions,
        mangled: impl Into<String>,
        address: Option<Address>,
        facts: ProgramFacts,
    ) -> Self {
        Self { program: None, options, mangled: mangled.into(), address, facts: Some(facts) }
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
        if let Some(facts) = &self.facts {
            return facts.architecture_size;
        }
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
        if let Some(facts) = &self.facts {
            return facts.function_exists;
        }
        let (Some(program), Some(address)) = (&self.program, &self.address) else {
            return false;
        };
        function_exists_at(program.as_ref(), address)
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
    fn program_facts_stand_in_for_the_program() {
        let facts = ProgramFacts { architecture_size: 32, function_exists: true };
        let mut options = MicrosoftDemanglerOptions::new();
        options.set_interpretation(MsCInterpretation::FunctionIfExists);
        let c = MicrosoftMangledContext::with_program_facts(options.clone(), "_f", None, facts);
        assert_eq!(c.architecture_size(), 32);
        assert!(c.should_interpret_as_function());
        assert!(c.program().is_none());
        let none = ProgramFacts { architecture_size: 64, function_exists: false };
        let c = MicrosoftMangledContext::with_program_facts(options, "_f", None, none);
        assert_eq!(c.architecture_size(), 64);
        assert!(!c.should_interpret_as_function());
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
