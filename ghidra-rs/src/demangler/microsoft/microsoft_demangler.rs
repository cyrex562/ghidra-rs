use std::cell::{Ref, RefCell};
use std::sync::Arc;

use crate::demangler::demangle_exception::DemangledException;
use crate::demangler::demangled::Demangled;
use crate::demangler::demangled_data_type::DemangledDataType;
use crate::demangler::demangled_object::DemangledObject;
use crate::demangler::demangler::Demangler;
use crate::demangler::demangler_options::DemanglerOptions;
use crate::demangler::mangled_context::MangledContext;
use crate::demangler::md_mang::MdMang;
use crate::demangler::md_parsable_item::ItemId;
use crate::demangler::microsoft::microsoft_demangler_options::MicrosoftDemanglerOptions;
use crate::demangler::microsoft::microsoft_demangler_util;
use crate::demangler::microsoft::microsoft_mangled_context::MicrosoftMangledContext;
use crate::program::model::address::Address;
use crate::program::model::listing::Program;
use crate::util::classfinder::extension_point::ExtensionPoint;

/// Executable format name reported by the (unported) `PeLoader`, mirrored here as a bare constant
/// since [`MicrosoftDemangler::can_demangle`] only ever needs the string value, not the loader's
/// full (18-method) surface. Mirrors `PeLoader.PE_NAME`.
const PE_NAME: &str = "Portable Executable (PE)";

/// Executable format name reported by the (unported) `MSCoffLoader`, the same treatment as
/// [`PE_NAME`]. Mirrors `MSCoffLoader.MSCOFF_NAME`.
const MSCOFF_NAME: &str = "MS Common Object File Format (COFF)";

/// A finished Microsoft demangling: the demangler (which owns the parse tree) and the root item
/// of that tree. Stands in for the `MDParsableItem`/`MDDataType` objects Java's
/// `getMdItem()`/`getMdType()` hand out, which are nodes of the demangler's own graph.
pub struct MdDemangling {
    /// The demangler that holds the parse tree; render any node with
    /// [`MdMang::to_string_of`].
    pub mdm: MdMang,
    /// The root of the parse tree.
    pub item: ItemId,
}

/// A class for demangling debug symbols created using Microsoft Visual Studio.
///
/// Mirrors `ghidra.app.util.demangler.microsoft.MicrosoftDemangler`.
///
/// Only the `item`/`mdType` fields have public getters in the original (`getMdItem`/`getMdType`);
/// the `demangler`/`object`/`dataType` fields are pure locals of `demangle`/`demangleType` in this
/// port, since nothing outside those methods ever reads them. [`Demangler::demangle`] takes `&self`
/// (see that trait's docs), so `item`/`md_type` need interior mutability to mirror the original's
/// field assignments.
///
/// [`Demangler::demangle`]'s context/options are the base (non-Microsoft) types, since that's what
/// the already-ported `Demangler` trait's signature carries; the Microsoft-specific
/// `MicrosoftDemanglerOptions` fields (error on remaining characters, interpretation, output
/// options) therefore fall back to their defaults rather than a caller's actual values in that
/// path, and Java's `instanceof MicrosoftMangledContext`/`MicrosoftDemanglerOptions` "wrong
/// context type" errors cannot occur. Callers that need full fidelity should use
/// [`MicrosoftDemangler::demangle_microsoft`] and [`MicrosoftDemangler::demangle_type`], which take
/// the real [`MicrosoftMangledContext`].
pub struct MicrosoftDemangler {
    item: RefCell<Option<MdDemangling>>,
    md_type: RefCell<Option<MdDemangling>>,
}

impl MicrosoftDemangler {
    /// Mirrors `MicrosoftDemangler()`.
    pub fn new() -> Self {
        Self { item: RefCell::new(None), md_type: RefCell::new(None) }
    }

    /// Mirrors the `MDMangGhidra` set-up shared by `demangle` and `demangleType`.
    fn new_demangler(context: &MicrosoftMangledContext) -> MdMang {
        let options = context.options();
        let mut demangler = MdMang::new_ghidra();
        demangler.set_mangled_symbol(context.mangled());
        demangler.set_error_on_remaining_chars(options.error_on_remaining_chars());
        demangler.set_demangle_only_known_patterns(options.demangle_only_known_patterns());
        demangler.set_architecture_size(context.architecture_size());
        demangler.set_is_function(context.should_interpret_as_function());
        demangler
    }

    /// Mirrors the `getOutputOptions()` set-up done after the original demangled text was taken.
    fn apply_output_options(demangler: &mut MdMang, options: &MicrosoftDemanglerOptions) {
        let output = demangler.get_output_options_mut();
        output.set_use_encoded_anonymous_namespace(options.use_encoded_anonymous_namespace());
        output.set_apply_udt_argument_type_tag(options.apply_udt_argument_type_tag());
    }

    /// Attempts to demangle the mangled string of the context into an object.
    ///
    /// Mirrors `demangle(MangledContext)` for a context that is already a
    /// [`MicrosoftMangledContext`].
    pub fn demangle_microsoft(
        &self,
        context: &MicrosoftMangledContext,
    ) -> Result<Option<Box<dyn DemangledObject>>, DemangledException> {
        let mangled = context.mangled().to_string();
        let mut demangler = Self::new_demangler(context);
        let item = match demangler.demangle() {
            Ok(Some(item)) => item,
            Ok(None) => return Ok(None),
            Err(_e) => return Err(DemangledException::from_invalid_mangled_name(true)),
        };

        // The item's toString() method is influenced by the demangler output options, so we get
        // the originalDemangled string before we change the output options to what we desire for
        // Ghidra processing.
        let original_demangled = demangler.to_string_of(item);
        Self::apply_output_options(&mut demangler, context.options());

        let mut object = microsoft_demangler_util::convert_to_demangled_object(
            &mut demangler,
            item,
            &mangled,
            &original_demangled,
        )?;
        if let Some(object) = object.as_mut() {
            object.set_mangled_context(MangledContext::new(
                context.program(),
                context.options().base().clone(),
                mangled,
                context.address(),
            ));
        }
        *self.item.borrow_mut() = Some(MdDemangling { mdm: demangler, item });
        Ok(object)
    }

    /// Attempts to demangle the type string of the mangled context into a type.
    ///
    /// Mirrors `demangleType(MangledContext)`. Unlike [`Demangler::demangle`], this isn't
    /// constrained by any trait signature, so it takes the real [`MicrosoftMangledContext`]
    /// directly for full fidelity.
    pub fn demangle_type(
        &self,
        context: &MicrosoftMangledContext,
    ) -> Result<Option<DemangledDataType>, DemangledException> {
        let mangled = context.mangled().to_string();
        let mut demangler = Self::new_demangler(context);
        let md_type = match demangler.demangle_type() {
            Ok(md_type) => md_type,
            Err(_e) => return Err(DemangledException::from_invalid_mangled_name(true)),
        };

        let original_demangled = demangler.to_string_of(md_type);
        Self::apply_output_options(&mut demangler, context.options());

        let mut data_type = microsoft_demangler_util::convert_to_demangled_data_type(
            &mut demangler,
            md_type,
            &mangled,
            &original_demangled,
        )?;
        data_type.set_mangled_context(MangledContext::new(
            context.program(),
            context.options().base().clone(),
            mangled,
            context.address(),
        ));
        *self.md_type.borrow_mut() = Some(MdDemangling { mdm: demangler, item: md_type });
        Ok(Some(data_type))
    }

    /// Returns the parse tree used in demangling to a [`DemangledObject`]; `None` if nothing has
    /// been demangled yet, or the last item wasn't demangled.
    ///
    /// Mirrors `getMdItem()`.
    pub fn md_item(&self) -> Ref<'_, Option<MdDemangling>> {
        self.item.borrow()
    }

    /// Returns the parse tree used in demangling to a [`DemangledDataType`]; `None` if nothing
    /// has been demangled yet, or the last type wasn't demangled.
    ///
    /// Mirrors `getMdType()`.
    pub fn md_type(&self) -> Ref<'_, Option<MdDemangling>> {
        self.md_type.borrow()
    }

    /// Creates default options for the Microsoft demangler, with the real covariant
    /// `MicrosoftDemanglerOptions` return type.
    ///
    /// Mirrors the actual declared return type of `createDefaultOptions()`; the `Demangler` trait
    /// method of the same name (implemented below) is limited to the base `DemanglerOptions`, see
    /// this struct's docs.
    pub fn create_default_microsoft_options(&self) -> MicrosoftDemanglerOptions {
        MicrosoftDemanglerOptions::new()
    }

    /// Creates a Microsoft mangled context, with the real covariant `MicrosoftMangledContext`
    /// return type.
    ///
    /// Mirrors the actual declared return type of
    /// `createMangledContext(String, DemanglerOptions, Program, Address)`; folds in the private
    /// `getMicrosoftOptions` helper.
    pub fn create_microsoft_mangled_context(
        &self,
        mangled: &str,
        options: Option<DemanglerOptions>,
        program: Option<Arc<dyn Program>>,
        address: Option<Address>,
    ) -> MicrosoftMangledContext {
        let options = match options {
            Some(options) => MicrosoftDemanglerOptions::from_base(&options),
            None => self.create_default_microsoft_options(),
        };
        MicrosoftMangledContext::new(program, options, mangled.to_string(), address)
    }
}

impl Default for MicrosoftDemangler {
    fn default() -> Self {
        Self::new()
    }
}

impl ExtensionPoint for MicrosoftDemangler {}

impl Demangler for MicrosoftDemangler {
    /// Mirrors `canDemangle(Program)`.
    fn can_demangle(&self, program: &dyn Program) -> bool {
        let executable_format = program.get_executable_format();
        executable_format.contains(PE_NAME) || executable_format.contains(MSCOFF_NAME)
    }

    /// Mirrors `demangle(MangledContext)`. See this struct's docs for how the `instanceof
    /// MicrosoftMangledContext`/`instanceof MicrosoftDemanglerOptions` checks in the original are
    /// handled given this trait's fixed (base-typed) signature.
    fn demangle(
        &self,
        context: &MangledContext,
    ) -> Result<Option<Box<dyn DemangledObject>>, DemangledException> {
        let microsoft_context = MicrosoftMangledContext::new(
            context.program(),
            MicrosoftDemanglerOptions::from_base(context.options()),
            context.mangled().to_string(),
            context.address(),
        );
        self.demangle_microsoft(&microsoft_context)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framework::model::DomainObject;
    use crate::program::model::address::{AddressSpace, AddressSpaceType, DefaultAddressFactory};

    struct MockProgram {
        executable_format: String,
        address_factory: Option<Arc<DefaultAddressFactory>>,
    }

    impl DomainObject for MockProgram {}

    impl Program for MockProgram {
        fn get_name(&self) -> String {
            "mock.bin".to_string()
        }

        fn get_language_id(&self) -> String {
            "mock_language".to_string()
        }

        fn get_executable_format(&self) -> String {
            self.executable_format.clone()
        }

        fn get_address_factory(&self) -> Option<Arc<dyn crate::program::model::address::AddressFactory>> {
            self.address_factory
                .clone()
                .map(|f| f as Arc<dyn crate::program::model::address::AddressFactory>)
        }
    }

    fn pe_program() -> MockProgram {
        MockProgram { executable_format: PE_NAME.to_string(), address_factory: None }
    }

    fn demangle(mangled: &str) -> Result<Option<Box<dyn DemangledObject>>, DemangledException> {
        let demangler = MicrosoftDemangler::new();
        let context = demangler.create_mangled_context(mangled, None, None, None);
        demangler.demangle(&context)
    }

    fn signature(mangled: &str) -> String {
        demangle(mangled).expect("demangles").expect("an object").get_signature_formatted(false)
    }

    #[test]
    fn can_demangle_accepts_pe_format() {
        let demangler = MicrosoftDemangler::new();
        let program = pe_program();
        assert!(demangler.can_demangle(&program));
    }

    #[test]
    fn can_demangle_accepts_mscoff_format() {
        let demangler = MicrosoftDemangler::new();
        let program = MockProgram {
            executable_format: format!("Some {MSCOFF_NAME} variant"),
            address_factory: None,
        };
        assert!(demangler.can_demangle(&program));
    }

    #[test]
    fn can_demangle_rejects_unrelated_format() {
        let demangler = MicrosoftDemangler::new();
        let program = MockProgram { executable_format: "ELF".to_string(), address_factory: None };
        assert!(!demangler.can_demangle(&program));
    }

    #[test]
    fn demangle_errors_on_blank_mangled_string() {
        let demangler = MicrosoftDemangler::new();
        let context = demangler.create_mangled_context("   ", None, None, None);

        let result = demangler.demangle(&context);

        match result {
            Err(err) => assert!(err.is_invalid_mangled_name()),
            Ok(_) => panic!("expected an error for a blank mangled string"),
        }
    }

    #[test]
    fn demangle_skips_symbol_not_matching_known_pattern() {
        // Default DemanglerOptions has demangle_only_known_patterns = true. '{' doesn't start a
        // known pattern, so MDMangGhidra.demangle() returns null (mapped to Ok(None)).
        let result = demangle("{not_a_known_pattern").expect("known-pattern skip should not error");
        assert!(result.is_none());
    }

    #[test]
    fn demangle_errors_on_a_malformed_mangled_name() {
        // `?fn@@3PE6AHH@ZA` is not a valid pointer-to-function; `MDMangBaseTest` records that
        // the Ghidra demangler fails on it.
        match demangle("?fn@@3PE6AHH@ZA") {
            Err(err) => assert!(err.is_invalid_mangled_name()),
            Ok(_) => panic!("expected an error"),
        }
    }

    #[test]
    fn a_global_function_becomes_a_demangled_function() {
        let demangler = MicrosoftDemangler::new();
        let context = demangler.create_mangled_context("?foo@@YAHXZ", None, None, None);
        let object = demangler.demangle(&context).unwrap().expect("object");
        assert_eq!(object.get_name(), "foo");
        assert_eq!(object.get_original_demangled(), "int __cdecl foo(void)");
        assert_eq!(object.get_mangled_string(), "?foo@@YAHXZ");
        // The throw attribute (`Z`) is set to its empty text, which the signature separates with
        // a space, exactly as `DemangledFunction.getSignature` does.
        assert_eq!(object.get_signature_formatted(false), "int __cdecl foo(void) ");
        assert!(object.get_mangled_context().is_some());
    }

    #[test]
    fn a_member_function_gets_its_namespace_and_thiscall() {
        let object = demangle("?bar@Foo@@QAEHH@Z").unwrap().expect("object");
        assert_eq!(object.get_name(), "bar");
        assert_eq!(object.get_namespace_string(), "Foo::bar(int)");
        let signature = object.get_signature_formatted(false);
        assert!(signature.contains("__thiscall"), "{signature}");
        assert!(signature.contains("Foo::bar(int)"), "{signature}");
    }

    #[test]
    fn a_variable_becomes_a_demangled_variable_with_its_data_type() {
        let object = demangle("?var@@3HA").unwrap().expect("object");
        assert_eq!(object.get_name(), "var");
        assert_eq!(object.get_signature_formatted(false), "int var");
    }

    #[test]
    fn a_namespaced_pointer_variable_keeps_its_namespace_chain() {
        let object = demangle("?p@ns@@3PAHA").unwrap().expect("object");
        assert_eq!(object.get_namespace_string(), "ns::p");
        assert_eq!(object.get_signature_formatted(false), "int * ns::p");
    }

    #[test]
    fn a_string_symbol_becomes_a_demangled_string() {
        let object = demangle("??_C@_1BA@KFOBIOMM@?$AAT?$AAY?$AAP?$AAE?$AAL?$AAI?$AAB?$AA?$AA@").unwrap().expect("object");
        assert_eq!(object.get_name(), "`string'");
        // The Ghidra demangler prints the literal's text, not `string'.
        assert_eq!(object.get_original_demangled(), "TYPELIB");
    }

    #[test]
    fn a_vftable_becomes_a_variable() {
        let object = demangle("??_7Foo@@6B@").unwrap().expect("object");
        assert_eq!(object.get_name(), "`vftable'");
        assert_eq!(object.get_namespace_string(), "Foo::`vftable'");
    }

    #[test]
    fn a_c_symbol_without_a_function_interpretation_is_not_an_object() {
        // `MDObjectC` has no calling convention unless it is read as a function.
        assert!(demangle("_name").unwrap().is_none());
    }

    #[test]
    fn a_function_pointer_parameter_is_a_function_like_data_type() {
        let signature = signature("?f@@YAXP6AHH@Z@Z");
        assert_eq!(signature, "void __cdecl f(int (__cdecl *)(int)) ");
    }

    #[test]
    fn a_data_type_symbol_is_refused_as_an_object() {
        match demangle(".?AVFoo@@") {
            Err(e) => assert_eq!(e.to_string(), "DemangledDataType instead of DemangledObject"),
            Ok(_) => panic!("expected an error"),
        }
    }

    #[test]
    fn demangle_type_converts_a_data_type_symbol() {
        let demangler = MicrosoftDemangler::new();
        let context = demangler.create_microsoft_mangled_context(".?AVFoo@ns@@", None, None, None);
        let data_type = demangler.demangle_type(&context).unwrap().expect("a data type");
        assert_eq!(data_type.get_signature(), "class ns::Foo");
        let md_type = demangler.md_type();
        let demangling = md_type.as_ref().expect("the parse tree is kept");
        let mut mdm = demangling.mdm.clone();
        assert_eq!(mdm.to_string_of(demangling.item), "class ns::Foo");
    }

    #[test]
    fn md_item_keeps_the_parse_tree_of_the_last_demangling() {
        let demangler = MicrosoftDemangler::new();
        assert!(demangler.md_item().is_none());
        let context = demangler.create_mangled_context("?var@@3HA", None, None, None);
        demangler.demangle(&context).unwrap();
        let item = demangler.md_item();
        let demangling = item.as_ref().expect("kept");
        let mut mdm = demangling.mdm.clone();
        assert_eq!(mdm.to_string_of(demangling.item), "int var");
    }

    #[test]
    fn create_default_microsoft_options_matches_java_defaults() {
        let demangler = MicrosoftDemangler::new();
        let options = demangler.create_default_microsoft_options();

        assert!(options.error_on_remaining_chars());
        assert_eq!(
            options.interpretation(),
            crate::demangler::microsoft::ms_c_interpretation::MsCInterpretation::FunctionIfExists
        );
        assert!(options.use_encoded_anonymous_namespace());
        assert!(!options.apply_udt_argument_type_tag());
    }

    #[test]
    fn create_microsoft_mangled_context_computes_architecture_size_from_program() {
        let space = AddressSpace::new("ram", 64, 1, AddressSpaceType::Ram, 0);
        let factory = Arc::new(DefaultAddressFactory::new(vec![space]));
        let program: Arc<dyn Program> =
            Arc::new(MockProgram { executable_format: PE_NAME.to_string(), address_factory: Some(factory) });
        let demangler = MicrosoftDemangler::new();

        let context =
            demangler.create_microsoft_mangled_context("?foo@@YAHXZ", None, Some(program), None);

        assert_eq!(context.architecture_size(), 64);
    }

    #[test]
    fn create_microsoft_mangled_context_architecture_size_is_zero_without_program() {
        let demangler = MicrosoftDemangler::new();

        let context = demangler.create_microsoft_mangled_context("?foo@@YAHXZ", None, None, None);

        assert_eq!(context.architecture_size(), 0);
    }

    #[test]
    fn demangle_type_errors_on_blank_mangled_string() {
        let demangler = MicrosoftDemangler::new();
        let context = demangler.create_microsoft_mangled_context("  ", None, None, None);

        let result = demangler.demangle_type(&context);

        match result {
            Err(err) => assert!(err.is_invalid_mangled_name()),
            Ok(_) => panic!("expected an error for a blank mangled string"),
        }
    }

    #[test]
    fn md_item_and_md_type_start_empty() {
        let demangler = MicrosoftDemangler::new();
        assert!(demangler.md_item().is_none());
        assert!(demangler.md_type().is_none());
    }
}
