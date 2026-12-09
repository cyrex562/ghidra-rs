//! Port of `ghidra.app.plugin.core.analysis.MicrosoftDemanglerAnalyzer` (Ghidra 12.2 release):
//! "Demangler Microsoft", the version of the demangler analyzer that handles Microsoft symbols.
//! On by default.
//!
//! After a function is created, this analyzer attempts to demangle its name and apply datatypes
//! to its parameters. It analyzes the programs the Microsoft demangler can demangle (executable
//! format `Portable Executable (PE)` or `MS Common Object File Format (COFF)`, see
//! [`MicrosoftDemangler::can_demangle`]); the GNU analyzer decides by its own condition, so both
//! run on a program that fits both (a MinGW PE), exactly as in the release.
//!
//! # Deviations
//!
//! * The release builds the editors of its two custom options (`MsdApplyOptionsEditor`,
//!   `MsdOutputOptionsEditor`, Swing panels) for the options dialog; there is no dialog here, so
//!   only the options and their values are registered.
//! * The release's `MangledContext` carries the program; this crate's carries none (see
//!   [`AbstractDemanglerAnalyzer`]), so `do_demangle` reads from the program it is given what
//!   the Microsoft context needs of it (the architecture size and whether a function exists at
//!   the address, [`ProgramFacts`]) and hands them to the context.
//! * `getCustomOption` hands back a `CustomOption` value rather than the registered object, so
//!   `optionsChanged` copies the value's state into the analyzer's own option objects.

use crate::app::plugin::core::analysis::abstract_demangler_analyzer::{
    demangle_added, AbstractDemanglerAnalyzer, AbstractDemanglerAnalyzerState,
};
use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::app::services::analyzer_type::AnalyzerType;
use crate::app::util::importer::message_log::MessageLog;
use crate::demangler::demangle_exception::DemangledException;
use crate::demangler::demangled_object::DemangledObject;
use crate::demangler::demangler::Demangler;
use crate::demangler::demangler_options::DemanglerOptions;
use crate::demangler::mangled_context::MangledContext;
use crate::demangler::microsoft::microsoft_demangler::MicrosoftDemangler;
use crate::demangler::microsoft::microsoft_demangler_options::MicrosoftDemanglerOptions;
use crate::demangler::microsoft::microsoft_mangled_context::{MicrosoftMangledContext, ProgramFacts};
use crate::demangler::microsoft::options::{MsdApplyOption, MsdOutputOption};
use crate::framework::options::custom_option::CustomOption;
use crate::framework::options::g_properties::GProperties;
use crate::framework::options::{OptionType, Options};
use crate::program::model::address::AddressSetView;
use crate::program::model::listing::Program;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// `MicrosoftDemanglerAnalyzer.NAME`.
pub const NAME: &str = "Demangler Microsoft";
const DESCRIPTION: &str =
    "After a function is created, this analyzer will attempt to demangle the name and apply datatypes to parameters.";

/// `MicrosoftDemanglerAnalyzer.APPLY_OPTIONS_LABEL`.
pub const APPLY_OPTIONS_LABEL: &str = "msdApplyOptions";
const OUTPUT_OPTIONS_LABEL: &str = "msdOutputOptions";

const APPLY_OPTIONS_DESCRIPTION: &str = "Configures how demangling is applied";
const OUTPUT_OPTIONS_DESCRIPTION: &str = "Controls demangled output";

/// The analyzer. Mirrors `MicrosoftDemanglerAnalyzer`.
pub struct MicrosoftDemanglerAnalyzer {
    base: AbstractAnalyzerBase,
    state: AbstractDemanglerAnalyzerState,
    demangler: MicrosoftDemangler,
    apply_option: MsdApplyOption,
    output_option: MsdOutputOption,
    ms_options: MicrosoftDemanglerOptions,
}

impl MicrosoftDemanglerAnalyzer {
    /// Mirrors `MicrosoftDemanglerAnalyzer()` and the constructor of `AbstractDemanglerAnalyzer`:
    /// a byte analyzer at `DATA_TYPE_PROPOGATION` priority moved before three times, supporting
    /// one-time analysis, on by default.
    pub fn new() -> Self {
        let mut base = AbstractAnalyzerBase::new(NAME, DESCRIPTION, AnalyzerType::ByteAnalyzer);
        base.set_priority(AnalysisPriority::data_type_propagation().before().before().before());
        base.set_supports_one_time_analysis(true);
        base.set_default_enablement(true);
        let ms_options = MicrosoftDemanglerOptions::new();
        // the options registered with the values of the demangler's own defaults
        let apply_option = MsdApplyOption::new(
            ms_options.demangle_only_known_patterns(),
            ms_options.base().apply_signature(),
            ms_options.base().apply_calling_convention(),
            ms_options.interpretation(),
        );
        let output_option = MsdOutputOption::new(
            ms_options.use_encoded_anonymous_namespace(),
            ms_options.apply_udt_argument_type_tag(),
        );
        MicrosoftDemanglerAnalyzer {
            base,
            state: AbstractDemanglerAnalyzerState::default(),
            demangler: MicrosoftDemangler::new(),
            apply_option,
            output_option,
            ms_options,
        }
    }

    /// The Microsoft options the analyzer's settings make.
    pub fn microsoft_options(&self) -> &MicrosoftDemanglerOptions {
        &self.ms_options
    }

    /// The current "apply" option value.
    pub fn apply_option(&self) -> &MsdApplyOption {
        &self.apply_option
    }

    /// The current "output" option value.
    pub fn output_option(&self) -> &MsdOutputOption {
        &self.output_option
    }
}

impl Default for MicrosoftDemanglerAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

/// Copies the state of a custom option value into `target` (`getCustomOption` hands a value, not
/// the registered object).
fn copy_state(source: &dyn CustomOption, target: &mut dyn CustomOption) {
    let mut properties = GProperties::new("option");
    source.write_state(&mut properties);
    target.read_state(&properties);
}

impl AbstractDemanglerAnalyzer for MicrosoftDemanglerAnalyzer {
    fn demangler_state(&mut self) -> &mut AbstractDemanglerAnalyzerState {
        &mut self.state
    }

    /// Mirrors `getOptions()`: the base part of the Microsoft options.
    fn get_options(&self) -> DemanglerOptions {
        self.ms_options.base().clone()
    }

    /// Mirrors `doDemangle(MangledContext, MessageLog)`: the context of the release is the
    /// Microsoft context of the analyzer's options.
    fn do_demangle(
        &self,
        program: &dyn Program,
        mangled_context: &MangledContext,
        _log: &mut MessageLog,
    ) -> Result<Option<Box<dyn DemangledObject>>, DemangledException> {
        let address = mangled_context.address();
        let facts = ProgramFacts::of(program, address.as_ref());
        let context = MicrosoftMangledContext::with_program_facts(
            self.ms_options.clone(),
            mangled_context.mangled(),
            address,
            facts,
        );
        self.demangler.demangle_microsoft(&context)
    }
}

impl AbstractAnalyzer for MicrosoftDemanglerAnalyzer {
    fn base(&self) -> &AbstractAnalyzerBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
        &mut self.base
    }

    /// Mirrors `canAnalyze(Program)`: `demangler.canDemangle(program)`.
    fn can_analyze(&self, program: &dyn Program) -> bool {
        self.demangler.can_demangle(program)
    }

    fn added(
        &mut self,
        program: &mut dyn Program,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        demangle_added(self, program, set, monitor, log)
    }

    /// Mirrors `registerOptions(Options, Program)`.
    fn register_options(&self, options: &mut dyn Options, _program: &dyn Program) {
        options.register_option_with_editor(
            APPLY_OPTIONS_LABEL,
            OptionType::CustomType,
            Some(Box::new(self.apply_option.clone())),
            None,
            APPLY_OPTIONS_DESCRIPTION,
            None,
        );
        options.register_option_with_editor(
            OUTPUT_OPTIONS_LABEL,
            OptionType::CustomType,
            Some(Box::new(self.output_option)),
            None,
            OUTPUT_OPTIONS_DESCRIPTION,
            None,
        );
    }

    /// Mirrors `optionsChanged(Options, Program)`.
    fn options_changed(&mut self, options: &dyn Options, _program: &dyn Program) {
        let apply = options.get_custom_option(APPLY_OPTIONS_LABEL, Box::new(self.apply_option.clone()));
        copy_state(apply.as_ref(), &mut self.apply_option);
        let output = options.get_custom_option(OUTPUT_OPTIONS_LABEL, Box::new(self.output_option));
        copy_state(output.as_ref(), &mut self.output_option);

        let ms = &mut self.ms_options;
        ms.base_mut().set_apply_signature(self.apply_option.apply_signature());
        ms.base_mut().set_apply_calling_convention(self.apply_option.apply_calling_convention());
        ms.base_mut().set_demangle_only_known_patterns(self.apply_option.demangle_only_known_patterns());
        ms.set_interpretation(self.apply_option.interpretation());
        ms.set_use_encoded_anonymous_namespace(self.output_option.use_encoded_anonymous_namespace());
        ms.set_apply_udt_argument_type_tag(self.output_option.apply_udt_argument_type_tag());
        ms.set_error_on_remaining_chars(true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{
        all_memory, at, create_function, function, program_of_language, Block,
    };
    use crate::app::services::analyzer::Analyzer;
    use crate::demangler::microsoft::ms_c_interpretation::MsCInterpretation;
    use crate::program::database::program_db::ProgramDB;
    use crate::program::model::data::function_definition_value::SignatureDataType;
    use crate::program::model::symbol::{SourceType, Symbol, SymbolTable, SymbolType};
    use crate::util::task::DummyMonitor;

    // ----------------------------------------------------------------------- the analyzer

    #[test]
    fn it_is_a_default_on_byte_analyzer_three_steps_before_data_type_propagation() {
        let analyzer = MicrosoftDemanglerAnalyzer::new();
        assert_eq!(Analyzer::get_name(&analyzer), "Demangler Microsoft");
        assert_eq!(Analyzer::get_analysis_type(&analyzer), AnalyzerType::ByteAnalyzer);
        assert!(analyzer.base().default_enablement());
        assert!(analyzer.base().supports_one_time_analysis());
        assert_eq!(
            Analyzer::get_priority(&analyzer).priority(),
            AnalysisPriority::data_type_propagation().priority() - 3
        );
        assert_eq!(
            Analyzer::get_description(&analyzer),
            "After a function is created, this analyzer will attempt to demangle the name and apply datatypes to parameters."
        );
    }

    struct FormatProgram(String);

    impl crate::framework::model::DomainObject for FormatProgram {}

    impl Program for FormatProgram {
        fn get_name(&self) -> String {
            "p".into()
        }
        fn get_language_id(&self) -> String {
            "x".into()
        }
        fn get_executable_format(&self) -> String {
            self.0.clone()
        }
    }

    #[test]
    fn it_analyzes_pe_and_coff_programs_only() {
        let analyzer = MicrosoftDemanglerAnalyzer::new();
        assert!(Analyzer::can_analyze(&analyzer, &FormatProgram("Portable Executable (PE)".to_string())));
        assert!(Analyzer::can_analyze(&analyzer, &FormatProgram("MS Common Object File Format (COFF)".to_string())));
        assert!(!Analyzer::can_analyze(&analyzer, &FormatProgram("Executable and Linking Format (ELF)".to_string())));
        assert!(!Analyzer::can_analyze(&analyzer, &FormatProgram("Mac OS X Mach-O".to_string())));
    }

    /// The analyzer and the GNU analyzer decide independently: a MinGW program (executable
    /// format PE, compiler `gcc`) fits both, as in the release.
    #[test]
    fn a_pe_program_with_a_gcc_compiler_fits_both_demangler_analyzers() {
        use crate::app::plugin::core::analysis::gnu_demangler_analyzer::GnuDemanglerAnalyzer;
        struct MingW;
        impl crate::framework::model::DomainObject for MingW {}
        impl Program for MingW {
            fn get_name(&self) -> String {
                "p".into()
            }
            fn get_language_id(&self) -> String {
                "x".into()
            }
            fn get_executable_format(&self) -> String {
                "Portable Executable (PE)".into()
            }
            fn get_compiler(&self) -> String {
                "gcc".into()
            }
        }
        assert!(Analyzer::can_analyze(&MicrosoftDemanglerAnalyzer::new(), &MingW));
        assert!(Analyzer::can_analyze(&GnuDemanglerAnalyzer::new(), &MingW));
    }

    // ----------------------------------------------------------------------- the options

    /// An options object holding the two custom options registered with it.
    #[derive(Default)]
    struct StoredOptions {
        apply: Option<MsdApplyOption>,
        output: Option<MsdOutputOption>,
    }

    impl Options for StoredOptions {
        fn register_option_with_editor(
            &mut self,
            option_name: &str,
            option_type: OptionType,
            default_value: Option<Box<dyn std::any::Any>>,
            _help: Option<Box<dyn crate::framework::seam_stubs::HelpLocation>>,
            _description: &str,
            _editor: Option<crate::util::function::Supplier<Box<dyn crate::framework::seam_stubs::PropertyEditor>>>,
        ) {
            assert_eq!(option_type, OptionType::CustomType);
            let value = default_value.expect("a default value");
            match option_name {
                APPLY_OPTIONS_LABEL => self.apply = Some(*value.downcast::<MsdApplyOption>().expect("an apply option")),
                OUTPUT_OPTIONS_LABEL => {
                    self.output = Some(*value.downcast::<MsdOutputOption>().expect("an output option"))
                }
                other => panic!("unexpected option {other}"),
            }
        }

        fn get_custom_option(&self, option_name: &str, default_value: Box<dyn CustomOption>) -> Box<dyn CustomOption> {
            match option_name {
                APPLY_OPTIONS_LABEL => self.apply.clone().map(|o| Box::new(o) as Box<dyn CustomOption>),
                OUTPUT_OPTIONS_LABEL => self.output.map(|o| Box::new(o) as Box<dyn CustomOption>),
                _ => None,
            }
            .unwrap_or(default_value)
        }
    }

    fn unused_program() -> FormatProgram {
        FormatProgram("Portable Executable (PE)".to_string())
    }

    #[test]
    fn the_options_start_with_the_demanglers_defaults() {
        let analyzer = MicrosoftDemanglerAnalyzer::new();
        let apply = analyzer.apply_option();
        assert!(apply.demangle_only_known_patterns());
        assert!(apply.apply_signature());
        assert!(apply.apply_calling_convention());
        assert_eq!(apply.interpretation(), MsCInterpretation::FunctionIfExists);
        let output = analyzer.output_option();
        assert!(output.use_encoded_anonymous_namespace());
        assert!(!output.apply_udt_argument_type_tag());
        assert!(analyzer.get_options().apply_signature());
    }

    #[test]
    fn register_options_registers_both_custom_options() {
        let analyzer = MicrosoftDemanglerAnalyzer::new();
        let mut options = StoredOptions::default();
        Analyzer::register_options(&analyzer, &mut options, &unused_program());
        assert_eq!(options.apply.as_ref(), Some(analyzer.apply_option()));
        assert_eq!(options.output.as_ref(), Some(analyzer.output_option()));
    }

    #[test]
    fn options_changed_pushes_both_options_into_the_demangler_options() {
        let mut analyzer = MicrosoftDemanglerAnalyzer::new();
        let mut options = StoredOptions::default();
        Analyzer::register_options(&analyzer, &mut options, &unused_program());

        options.apply = Some(MsdApplyOption::new(false, false, false, MsCInterpretation::NonFunction));
        options.output = Some(MsdOutputOption::new(false, true));
        Analyzer::options_changed(&mut analyzer, &options, &unused_program());

        let ms = analyzer.microsoft_options();
        assert!(!ms.demangle_only_known_patterns());
        assert!(!ms.base().apply_signature());
        assert!(!ms.base().apply_calling_convention());
        assert_eq!(ms.interpretation(), MsCInterpretation::NonFunction);
        assert!(!ms.use_encoded_anonymous_namespace());
        assert!(ms.apply_udt_argument_type_tag());
        assert!(ms.error_on_remaining_chars());
        assert!(!analyzer.get_options().apply_signature());
    }

    #[test]
    fn options_changed_without_stored_options_keeps_the_current_ones() {
        let mut analyzer = MicrosoftDemanglerAnalyzer::new();
        Analyzer::options_changed(&mut analyzer, &StoredOptions::default(), &unused_program());
        assert!(analyzer.microsoft_options().base().apply_signature());
        assert!(analyzer.microsoft_options().error_on_remaining_chars());
    }

    // ------------------------------------------------------------- application to a program

    /// `.text` at 0x100 (the Java suite's block), `ret` at every 0x10 and `int3` elsewhere, and
    /// `.rodata` at 0x2000 with 32 zero bytes.
    fn program(test: &str, language: &str) -> Option<ProgramDB> {
        let mut code = vec![0xccu8; 0x100];
        for offset in (0..0x100).step_by(0x10) {
            code[offset] = 0xc3;
        }
        let data = vec![0u8; 0x20];
        program_of_language(
            test,
            language,
            &[
                Block { name: ".text", start: 0x100, bytes: &code, execute: true },
                Block { name: ".rodata", start: 0x2000, bytes: &data, execute: false },
            ],
        )
    }

    fn program64(test: &str) -> Option<ProgramDB> {
        program(test, "x86:LE:64:default")
    }

    /// `createSymbol` of the Java suite: an `AddLabelCmd` with source ANALYSIS.
    fn create_symbol(db: &ProgramDB, offset: i64, mangled: &str) {
        db.get_symbol_table().write().unwrap().create_label(&at(db, offset), mangled, SourceType::Analysis).unwrap();
    }

    fn run(analyzer: &mut MicrosoftDemanglerAnalyzer, db: &mut ProgramDB) -> MessageLog {
        let mut log = MessageLog::new();
        let everything = all_memory(db);
        assert!(Analyzer::added(analyzer, db, &everything, &DummyMonitor, &mut log).unwrap());
        log
    }

    fn analyze(db: &mut ProgramDB) -> MessageLog {
        run(&mut MicrosoftDemanglerAnalyzer::new(), db)
    }

    fn prototype(db: &ProgramDB, offset: i64) -> String {
        let id = function(db, offset).expect("a function").id();
        let functions = db.get_function_store();
        let functions = functions.read().unwrap();
        let symbols = db.get_symbol_table();
        let symbols = symbols.read().unwrap();
        let externals = db.get_external_store();
        let externals = externals.read().unwrap();
        functions.prototype_string(id, &symbols, &externals, true).unwrap()
    }

    /// The names at `offset` with their primary flag and parent namespace id.
    fn symbol_names_at(db: &ProgramDB, offset: i64) -> Vec<(String, bool, i64)> {
        let symbols = db.get_symbol_table();
        let symbols = symbols.read().unwrap();
        symbols
            .get_symbols(&at(db, offset))
            .unwrap()
            .iter()
            .map(|s| (s.get_name().to_string(), s.is_primary(), s.get_parent_id()))
            .collect()
    }

    /// The path (`A::B`) of the namespace with `id`.
    fn namespace_path(db: &ProgramDB, id: i64) -> String {
        let symbols = db.get_symbol_table();
        let symbols = symbols.read().unwrap();
        let mut names = Vec::new();
        let mut current = id;
        while current != 0 {
            let symbol = symbols.get_symbol(current).unwrap().expect("a namespace symbol");
            names.push(symbol.get_name().to_string());
            current = symbol.get_parent_id();
        }
        names.reverse();
        names.join("::")
    }

    /// `testOptions__ApplyFunctionSignature`.
    #[test]
    fn the_signature_of_a_demangled_function_is_applied() {
        let Some(mut db) = program64("the_signature_of_a_demangled_function_is_applied") else { return };
        create_symbol(&db, 0x110, "?InvokeHelperV@COleDispatchDriver@@QAEXJGGPAXPBEPAD@Z");
        let log = analyze(&mut db);
        assert_eq!(log.to_string(), "");

        let id = function(&db, 0x110).expect("a function").id();
        let functions = db.get_function_store();
        let functions = functions.read().unwrap();
        let signature = functions.signature(id).expect("a signature");
        assert!(!signature.parameters.is_empty(), "Function signature not applied");
        assert_eq!(signature.parameters.len(), 6);
    }

    /// `testOptions__DoNotApplyFunctionSignature`: the option goes through the analyzer's
    /// registered options, as the Java test reads them back from the program's options.
    #[test]
    fn the_signature_is_not_applied_when_the_option_is_off() {
        let Some(mut db) = program64("the_signature_is_not_applied_when_the_option_is_off") else { return };
        create_symbol(&db, 0x110, "?InvokeHelperV@COleDispatchDriver@@QAEXJGGPAXPBEPAD@Z");

        let mut analyzer = MicrosoftDemanglerAnalyzer::new();
        let mut options = StoredOptions::default();
        Analyzer::register_options(&analyzer, &mut options, &unused_program());
        options.apply.as_mut().expect("the apply option").set_apply_signature(false);
        Analyzer::options_changed(&mut analyzer, &options, &unused_program());

        let log = run(&mut analyzer, &mut db);
        assert_eq!(log.to_string(), "");
        assert!(function(&db, 0x110).is_some());
        assert_eq!(prototype(&db, 0x110), "undefined InvokeHelperV(void)");
    }

    #[test]
    fn a_member_function_moves_into_its_class_and_takes_its_signature() {
        let Some(mut db) = program64("a_member_function_moves_into_its_class_and_takes_its_signature") else { return };
        create_symbol(&db, 0x120, "?bar@Foo@@QEAAHH@Z");
        let log = analyze(&mut db);
        assert_eq!(log.to_string(), "");

        let names = symbol_names_at(&db, 0x120);
        let (name, _, parent) = names.iter().find(|(_, primary, _)| *primary).cloned().unwrap();
        assert_eq!(name, "bar");
        assert_eq!(namespace_path(&db, parent), "Foo");
        // the mangled label stays, not primary, in the global namespace
        assert!(names.iter().any(|(n, p, parent)| n == "?bar@Foo@@QEAAHH@Z" && !p && *parent == 0), "{names:?}");

        let symbols = db.get_symbol_table();
        let class = symbols.read().unwrap().get_symbol(parent).unwrap().unwrap();
        assert_eq!(class.get_symbol_type(), SymbolType::Class);
        drop(symbols);

        let id = function(&db, 0x120).unwrap().id();
        {
            let functions = db.get_function_store();
            let functions = functions.read().unwrap();
            assert_eq!(functions.calling_convention_of(id), Some("__thiscall"));
            // `DemangledFunction.signatureSourceType` defaults to IMPORTED; only a C-style function
            // symbol sets DEFAULT (MicrosoftDemanglerUtil)
            assert_eq!(functions.signature_source(id), SourceType::Imported);
            let signature = functions.signature(id).unwrap();
            assert_eq!(signature.return_type, SignatureDataType::BuiltIn("int".to_string()));
            assert_eq!(signature.parameters.len(), 1);
            assert_eq!(signature.parameters[0].data_type, SignatureDataType::BuiltIn("int".to_string()));
        }
        assert_eq!(prototype(&db, 0x120), "int __thiscall bar(Foo * this, int param_1)");
    }

    #[test]
    fn a_vftable_is_labelled_in_its_class() {
        let Some(mut db) = program64("a_vftable_is_labelled_in_its_class") else { return };
        create_symbol(&db, 0x2000, "??_7Foo@@6B@");
        let log = analyze(&mut db);
        assert_eq!(log.to_string(), "");

        let names = symbol_names_at(&db, 0x2000);
        let (name, _, parent) = names.iter().find(|(_, primary, _)| *primary).cloned().unwrap();
        assert_eq!(name, "`vftable'");
        assert_eq!(namespace_path(&db, parent), "Foo");
        assert!(names.iter().any(|(n, p, parent)| n == "??_7Foo@@6B@" && !p && *parent == 0), "{names:?}");
    }

    /// `testApplyComplicatedFunctionSignatureHavingReference`.
    #[test]
    fn a_signature_with_function_pointer_parameters_is_applied() {
        let Some(mut db) = program64("a_signature_with_function_pointer_parameters_is_applied") else { return };
        create_symbol(&db, 0x110, "?f2@@YAP6AP6AHH@ZP6ADD@Z@ZAAP6AP6AHH@Z0@Z@Z");
        analyze(&mut db);

        let id = function(&db, 0x110).expect("a function").id();
        let functions = db.get_function_store();
        let functions = functions.read().unwrap();
        let signature = functions.signature(id).expect("a signature");
        assert_eq!(signature.parameters.len(), 1);
        let parameter = &signature.parameters[0];
        // a reference to a pointer to a function: pointers, to a type the program has no
        // definition of (see the data type of a function pointer)
        assert!(matches!(parameter.data_type, SignatureDataType::Pointer { .. }), "{:?}", parameter.data_type);
        assert!(matches!(signature.return_type, SignatureDataType::Pointer { .. }), "{:?}", signature.return_type);
    }

    #[test]
    fn symbols_that_are_not_mangled_are_left_alone() {
        let Some(mut db) = program64("symbols_that_are_not_mangled_are_left_alone") else { return };
        create_symbol(&db, 0x110, "plain_c_function");
        create_function(&db, 0x110);
        // an Itanium name: not the Microsoft demangler's
        create_symbol(&db, 0x120, "_ZN3geo4RectC2Eiii");
        create_function(&db, 0x120);
        let log = analyze(&mut db);
        assert_eq!(log.to_string(), "");
        assert_eq!(symbol_names_at(&db, 0x110)[0].0, "plain_c_function");
        assert_eq!(symbol_names_at(&db, 0x120)[0].0, "_ZN3geo4RectC2Eiii");
        assert_eq!(prototype(&db, 0x120), "undefined _ZN3geo4RectC2Eiii(void)");
    }

    #[test]
    fn running_twice_changes_nothing_more() {
        let Some(mut db) = program64("running_twice_changes_nothing_more") else { return };
        create_symbol(&db, 0x120, "?bar@Foo@@QEAAHH@Z");
        analyze(&mut db);
        let before = (symbol_names_at(&db, 0x120), prototype(&db, 0x120));
        let log = analyze(&mut db);
        assert_eq!(log.to_string(), "");
        assert_eq!((symbol_names_at(&db, 0x120), prototype(&db, 0x120)), before);
    }

    /// A 32-bit C-style symbol of a function (the context needs the architecture size and the
    /// function at the address, which the analyzer reads from the program).
    #[test]
    fn a_32_bit_stdcall_symbol_of_a_function_is_demangled_with_its_convention() {
        let Some(mut db) = program("a_32_bit_stdcall_symbol_of_a_function", "x86:LE:32:default") else { return };
        create_symbol(&db, 0x110, "_func_stdcall@12");
        create_function(&db, 0x110);
        let log = analyze(&mut db);
        assert_eq!(log.to_string(), "");

        let names = symbol_names_at(&db, 0x110);
        assert!(names.iter().any(|(n, primary, _)| n == "func_stdcall" && *primary), "{names:?}");
        let id = function(&db, 0x110).unwrap().id();
        let functions = db.get_function_store();
        assert_eq!(functions.read().unwrap().calling_convention_of(id), Some("__stdcall"));
    }

    /// Several mangled names on one function (what Function ID leaves when it matches more than one library
    /// function): the parameters of an applied demangled signature have default names, so their source is
    /// DEFAULT whatever the signature's (`ParameterDB.setName`), and `isDefinedFunctionDataTypes` does not let
    /// the first signature stop the later ones. The last one applied is the one that stays, as in stock Ghidra
    /// (`classes-msvc32-O0.exe` at `004030d0`; slice 17, X2).
    #[test]
    fn a_later_mangled_name_replaces_the_unnamed_parameters_of_an_earlier_one() {
        let Some(mut db) = program("a_later_mangled_name_replaces_the_unnamed_parameters", "x86:LE:32:default") else { return };
        create_function(&db, 0x110);
        // a primary name that does not demangle, as Function ID's `FID_conflict:` label is
        create_symbol(&db, 0x110, "FID_conflict_name");
        create_symbol(&db, 0x110, "??0CFoo@@QAE@H@Z");
        create_symbol(&db, 0x110, "??0CBar@@QAE@ABV0@@Z");
        let log = analyze(&mut db);
        assert_eq!(log.to_string(), "");

        let id = function(&db, 0x110).unwrap().id();
        {
            let functions = db.get_function_store();
            let functions = functions.read().unwrap();
            assert_eq!(functions.signature(id).expect("a signature").parameters.len(), 1);
        }
        // the mangled name applied last is the one whose parameter stays: an earlier signature's unnamed
        // parameter does not block it (before, the first applied signature kept its parameter)
        let names = symbol_names_at(&db, 0x110);
        let last = names.iter().rev().find(|(n, _, _)| n.starts_with("??0")).expect("a mangled name").0.clone();
        let (expected, other) =
            if last.contains("CBar") { ("CBar * param_1", "int param_1") } else { ("int param_1", "CBar * param_1") };
        let text = prototype(&db, 0x110);
        assert!(text.contains(expected), "{text} {names:?}");
        assert!(!text.contains(other), "{text} {names:?}");
    }

    #[test]
    fn a_32_bit_c_style_symbol_of_no_function_is_left_alone() {
        let Some(mut db) = program("a_32_bit_c_style_symbol_of_no_function", "x86:LE:32:default") else { return };
        create_symbol(&db, 0x2000, "_func_stdcall@12");
        let log = analyze(&mut db);
        assert_eq!(log.to_string(), "");
        assert_eq!(symbol_names_at(&db, 0x2000)[0].0, "_func_stdcall@12");
    }

    #[test]
    fn a_64_bit_c_style_symbol_of_a_function_is_left_alone() {
        let Some(mut db) = program64("a_64_bit_c_style_symbol_of_a_function_is_left_alone") else { return };
        create_symbol(&db, 0x110, "_func_cdecl");
        create_function(&db, 0x110);
        let log = analyze(&mut db);
        assert_eq!(log.to_string(), "");
        assert_eq!(symbol_names_at(&db, 0x110)[0].0, "_func_cdecl");
    }
}
