//! Port of `ghidra.app.plugin.core.analysis.GnuDemanglerAnalyzer` (Ghidra 12.2 release): "Demangler
//! GNU", the version of the demangler analyzer that handles GNU GCC symbols. On by default.
//!
//! After a function is created, this analyzer attempts to demangle its name and apply the
//! signature (types of the parameters) and the class of the function.
//!
//! # Deviations
//!
//! The release builds the editors of its options (a boolean editor and an enum editor that
//! filters the formats by the deprecated flag) for the options dialog; there is no dialog here,
//! so only the options and their values are registered.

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
use crate::demangler::gnu::gnu_demangler::GnuDemangler;
use crate::demangler::gnu::gnu_demangler_format::GnuDemanglerFormat;
use crate::demangler::gnu::gnu_demangler_options::GnuDemanglerOptions;
use crate::demangler::mangled_context::MangledContext;
use crate::framework::options::Options;
use crate::program::model::address::AddressSetView;
use crate::program::model::listing::Program;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

const NAME: &str = "Demangler GNU";
const DESCRIPTION: &str = "After a function is created, this analyzer will attempt to demangle the name and apply datatypes to parameters.";

const OPTION_NAME_DEMANGLE_USE_KNOWN_PATTERNS: &str = "Demangle Only Known Mangled Symbols";
const OPTION_DESCRIPTION_USE_KNOWN_PATTERNS: &str = "Only demangle symbols that follow known compiler mangling patterns. Leaving this option off may cause non-mangled symbols to get demangled.";

const OPTION_NAME_DEMANGLE_USE_STANDARD_REPLACEMENTS: &str = "Use Standard Text Replacements";
const OPTION_DESCRIPTION_STANDARD_REPLACEMENTS: &str =
    "Use text simplifications in demangled output, for example to use standard c++ typedefs.";

const OPTION_NAME_APPLY_SIGNATURE: &str = "Apply Function Signatures";
const OPTION_DESCRIPTION_APPLY_SIGNATURE: &str =
    "Apply any recovered function signature, in addition to the function name";

const OPTION_NAME_APPLY_CALLING_CONVENTION: &str = "Apply Function Calling Conventions";
const OPTION_DESCRIPTION_APPLY_CALLING_CONVENTION: &str = "Apply any recovered function signature calling convention";

/// `OPTION_NAME_USE_DEPRECATED_DEMANGLER`.
pub const OPTION_NAME_USE_DEPRECATED_DEMANGLER: &str = "Use Deprecated Demangler";
const OPTION_DESCRIPTION_DEPRECATED_DEMANGLER: &str =
    "Signals to use the deprecated demangler when the modern demangler cannot demangle a given string";

/// `OPTION_NAME_DEMANGLER_FORMAT`.
pub const OPTION_NAME_DEMANGLER_FORMAT: &str = "Demangler Format";
const OPTION_DESCRIPTION_DEMANGLER_FORMAT: &str = "The demangling format to use";

/// `OPTION_NAME_TIMEOUT_SECONDS`.
pub const OPTION_NAME_TIMEOUT_SECONDS: &str = "Timeout (seconds)";
const OPTION_DESCRIPTION_TIMEOUT_SECONDS: &str = "The maximum amount of seconds to spend demangling a string";

/// The analyzer. Mirrors `GnuDemanglerAnalyzer`.
pub struct GnuDemanglerAnalyzer {
    base: AbstractAnalyzerBase,
    state: AbstractDemanglerAnalyzerState,
    demangler: GnuDemangler,
    apply_function_signature: bool,
    apply_calling_convention: bool,
    demangle_only_known_patterns: bool,
    use_standard_replacements: bool,
    timeout_seconds: i64,
    demangler_format: GnuDemanglerFormat,
    use_deprecated_demangler: bool,
}

impl GnuDemanglerAnalyzer {
    /// Mirrors `GnuDemanglerAnalyzer()` and the constructor of `AbstractDemanglerAnalyzer`: a byte
    /// analyzer at `DATA_TYPE_PROPOGATION` priority moved before three times, supporting one-time
    /// analysis, on by default.
    pub fn new() -> Self {
        let mut base = AbstractAnalyzerBase::new(NAME, DESCRIPTION, AnalyzerType::ByteAnalyzer);
        base.set_priority(AnalysisPriority::data_type_propagation().before().before().before());
        base.set_supports_one_time_analysis(true);
        base.set_default_enablement(true);
        GnuDemanglerAnalyzer {
            base,
            state: AbstractDemanglerAnalyzerState::default(),
            demangler: GnuDemangler::new(),
            apply_function_signature: true,
            apply_calling_convention: true,
            demangle_only_known_patterns: false,
            use_standard_replacements: true,
            timeout_seconds: GnuDemanglerOptions::DEFAULT_TIMEOUT_SECONDS,
            demangler_format: GnuDemanglerFormat::Auto,
            use_deprecated_demangler: false,
        }
    }

    /// The GNU options the analyzer's settings make (`getOptions()`).
    fn gnu_options(&self) -> GnuDemanglerOptions {
        // the release throws IllegalArgumentException for a format the demangler lacks; the
        // options fall back to AUTO then
        let mut options = GnuDemanglerOptions::with_format_deprecated_timeout(
            self.demangler_format,
            self.use_deprecated_demangler,
            self.timeout_seconds,
        )
        .unwrap_or_else(|_| GnuDemanglerOptions::new());
        let base = options.base_mut();
        base.set_do_disassembly(true);
        base.set_apply_signature(self.apply_function_signature);
        base.set_apply_calling_convention(self.apply_calling_convention);
        base.set_demangle_only_known_patterns(self.demangle_only_known_patterns);
        options.set_use_standard_replacements(self.use_standard_replacements);
        options
    }
}

impl Default for GnuDemanglerAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractDemanglerAnalyzer for GnuDemanglerAnalyzer {
    fn demangler_state(&mut self) -> &mut AbstractDemanglerAnalyzerState {
        &mut self.state
    }

    fn get_options(&self) -> DemanglerOptions {
        self.gnu_options().base().clone()
    }

    fn do_demangle(
        &self,
        _program: &dyn Program,
        mangled_context: &MangledContext,
        _log: &mut MessageLog,
    ) -> Result<Option<Box<dyn DemangledObject>>, DemangledException> {
        self.demangler.demangle_with_options(mangled_context, &self.gnu_options())
    }
}

impl AbstractAnalyzer for GnuDemanglerAnalyzer {
    fn base(&self) -> &AbstractAnalyzerBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
        &mut self.base
    }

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

    fn register_options(&self, options: &mut dyn Options, _program: &dyn Program) {
        options.register_option(
            OPTION_NAME_APPLY_SIGNATURE,
            Box::new(self.apply_function_signature),
            None,
            OPTION_DESCRIPTION_APPLY_SIGNATURE,
        );
        options.register_option(
            OPTION_NAME_APPLY_CALLING_CONVENTION,
            Box::new(self.apply_calling_convention),
            None,
            OPTION_DESCRIPTION_APPLY_CALLING_CONVENTION,
        );
        options.register_option(
            OPTION_NAME_DEMANGLE_USE_KNOWN_PATTERNS,
            Box::new(self.demangle_only_known_patterns),
            None,
            OPTION_DESCRIPTION_USE_KNOWN_PATTERNS,
        );
        options.register_option(
            OPTION_NAME_DEMANGLE_USE_STANDARD_REPLACEMENTS,
            Box::new(self.use_standard_replacements),
            None,
            OPTION_DESCRIPTION_STANDARD_REPLACEMENTS,
        );
        options.register_option(
            OPTION_NAME_USE_DEPRECATED_DEMANGLER,
            Box::new(self.use_deprecated_demangler),
            None,
            OPTION_DESCRIPTION_DEPRECATED_DEMANGLER,
        );
        options.register_option(
            OPTION_NAME_DEMANGLER_FORMAT,
            Box::new(self.demangler_format.name().to_string()),
            None,
            OPTION_DESCRIPTION_DEMANGLER_FORMAT,
        );
        options.register_option(
            OPTION_NAME_TIMEOUT_SECONDS,
            Box::new(self.timeout_seconds),
            None,
            OPTION_DESCRIPTION_TIMEOUT_SECONDS,
        );
    }

    fn options_changed(&mut self, options: &dyn Options, _program: &dyn Program) {
        self.apply_function_signature = options.get_boolean(OPTION_NAME_APPLY_SIGNATURE, self.apply_function_signature);
        self.apply_calling_convention =
            options.get_boolean(OPTION_NAME_APPLY_CALLING_CONVENTION, self.apply_calling_convention);
        self.demangle_only_known_patterns =
            options.get_boolean(OPTION_NAME_DEMANGLE_USE_KNOWN_PATTERNS, self.demangle_only_known_patterns);
        self.use_standard_replacements =
            options.get_boolean(OPTION_NAME_DEMANGLE_USE_STANDARD_REPLACEMENTS, self.use_standard_replacements);
        self.timeout_seconds =
            options.get_long(OPTION_NAME_TIMEOUT_SECONDS, GnuDemanglerOptions::DEFAULT_TIMEOUT_SECONDS);
        let format_name = options.get_string(OPTION_NAME_DEMANGLER_FORMAT, self.demangler_format.name());
        self.demangler_format = GnuDemanglerFormat::ALL
            .iter()
            .copied()
            .find(|format| format.name() == format_name)
            .unwrap_or(GnuDemanglerFormat::Auto);
        self.use_deprecated_demangler =
            options.get_boolean(OPTION_NAME_USE_DEPRECATED_DEMANGLER, self.use_deprecated_demangler);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::services::analyzer::Analyzer;

    #[test]
    fn it_is_a_default_on_byte_analyzer_three_steps_before_data_type_propagation() {
        let analyzer = GnuDemanglerAnalyzer::new();
        assert_eq!(Analyzer::get_name(&analyzer), "Demangler GNU");
        assert_eq!(Analyzer::get_analysis_type(&analyzer), AnalyzerType::ByteAnalyzer);
        assert!(analyzer.base().default_enablement());
        assert!(analyzer.base().supports_one_time_analysis());
        assert_eq!(
            Analyzer::get_priority(&analyzer).priority(),
            AnalysisPriority::data_type_propagation().priority() - 3
        );
    }

    #[test]
    fn the_options_follow_the_analyzers_settings() {
        let mut analyzer = GnuDemanglerAnalyzer::new();
        let options = analyzer.gnu_options();
        assert!(options.base().apply_signature());
        assert!(options.base().apply_calling_convention());
        assert!(options.base().do_disassembly());
        assert!(!options.demangle_only_known_patterns());
        assert!(options.should_use_standard_replacements());
        assert_eq!(options.timeout_seconds(), 3);
        analyzer.apply_function_signature = false;
        analyzer.use_standard_replacements = false;
        let options = analyzer.gnu_options();
        assert!(!options.base().apply_signature());
        assert!(!options.should_use_standard_replacements());
    }

    #[test]
    fn it_demangles_gnu_programs_only() {
        use crate::app::util::opinion::elf_loader::ELF_NAME;
        use crate::framework::model::DomainObject;
        struct P(String);
        impl DomainObject for P {}
        impl Program for P {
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
        let analyzer = GnuDemanglerAnalyzer::new();
        assert!(Analyzer::can_analyze(&analyzer, &P(ELF_NAME.to_string())));
        assert!(!Analyzer::can_analyze(&analyzer, &P("Portable Executable (PE)".to_string())));
    }

    // ------------------------------------------------------------- application to a program

    use crate::app::plugin::core::analysis::test_support::{
        at, create_function, function, label, run_added, x86_program, Block,
    };
    use crate::program::database::program_db::ProgramDB;
    use crate::program::model::symbol::{SourceType, Symbol, SymbolTable, SymbolType};

    /// `.text` at 0x1000: `ret` at 0x1000, 0x1010 and 0x1020, `int3` elsewhere; `.rodata` at
    /// 0x2000 with 32 bytes, the first 16 two pointers into `.text`.
    fn program(test: &str) -> Option<ProgramDB> {
        let mut code = vec![0xccu8; 0x40];
        for offset in [0x00, 0x10, 0x20] {
            code[offset] = 0xc3;
        }
        let mut data = vec![0u8; 0x20];
        data[0..8].copy_from_slice(&0x1000u64.to_le_bytes());
        data[8..16].copy_from_slice(&0x1010u64.to_le_bytes());
        x86_program(
            test,
            &[
                Block { name: ".text", start: 0x1000, bytes: &code, execute: true },
                Block { name: ".rodata", start: 0x2000, bytes: &data, execute: false },
            ],
        )
    }

    fn analyze(db: &mut ProgramDB) -> MessageLog {
        let mut analyzer = GnuDemanglerAnalyzer::new();
        let mut log = MessageLog::new();
        let everything = crate::app::plugin::core::analysis::test_support::all_memory(db);
        assert!(Analyzer::added(&mut analyzer, db, &everything, &crate::util::task::DummyMonitor, &mut log).unwrap());
        log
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

    #[test]
    fn a_constructor_moves_into_its_class_and_takes_a_this_signature() {
        let Some(mut db) = program("a_constructor_moves_into_its_class_and_takes_a_this_signature") else {
            return;
        };
        label(&db, 0x1000, "_ZN3geo4RectC2Eiii");
        create_function(&db, 0x1000);
        let log = analyze(&mut db);
        assert_eq!(log.to_string(), "");

        let id = function(&db, 0x1000).unwrap().id();
        let symbols = db.get_symbol_table();
        {
            let functions = db.get_function_store();
            let functions = functions.read().unwrap();
            assert_eq!(functions.calling_convention_of(id), Some("__thiscall"));
            assert_eq!(functions.signature_source(id), SourceType::Analysis);
        }
        let names = symbol_names_at(&db, 0x1000);
        let (name, primary, parent) = names.iter().find(|(_, primary, _)| *primary).cloned().unwrap();
        assert_eq!(name, "Rect");
        assert!(primary);
        // the mangled label stays, not primary, in the global namespace
        assert!(names.iter().any(|(n, p, parent)| n == "_ZN3geo4RectC2Eiii" && !p && *parent == 0), "{names:?}");
        // Rect is a class inside the namespace geo
        let symbols = symbols.read().unwrap();
        let class = symbols.get_symbol(parent).unwrap().unwrap();
        assert_eq!((class.get_name(), class.get_symbol_type()), ("Rect", SymbolType::Class));
        let namespace = symbols.get_symbol(class.get_parent_id()).unwrap().unwrap();
        assert_eq!((namespace.get_name(), namespace.get_symbol_type()), ("geo", SymbolType::Namespace));
        drop(symbols);
        assert_eq!(
            prototype(&db, 0x1000),
            "undefined __thiscall Rect(Rect * this, int param_1, int param_2, int param_3)"
        );
    }

    #[test]
    fn a_function_in_a_namespace_keeps_its_convention_and_gets_its_parameters() {
        let Some(mut db) = program("a_function_in_a_namespace_keeps_its_convention") else { return };
        label(&db, 0x1010, "_ZN3geo5scaleEi");
        create_function(&db, 0x1010);
        analyze(&mut db);
        let names = symbol_names_at(&db, 0x1010);
        assert!(names.iter().any(|(n, p, _)| n == "scale" && *p), "{names:?}");
        assert_eq!(prototype(&db, 0x1010), "undefined scale(int param_1)");
        // geo stays a plain namespace: scale is no method
        let symbols = db.get_symbol_table();
        let symbols = symbols.read().unwrap();
        let (_, _, parent) = names.iter().find(|(_, p, _)| *p).cloned().unwrap();
        assert_eq!(symbols.get_symbol(parent).unwrap().unwrap().get_symbol_type(), SymbolType::Namespace);
    }

    #[test]
    fn symbols_that_are_not_mangled_or_have_a_signature_are_left_alone() {
        let Some(mut db) = program("symbols_that_are_not_mangled_or_have_a_signature_are_left_alone") else {
            return;
        };
        label(&db, 0x1000, "plain_c_function");
        create_function(&db, 0x1000);
        label(&db, 0x1010, "_Z3fooi");
        create_function(&db, 0x1010);
        // a signature of IMPORTED priority is not replaced: the function is skipped
        {
            let id = function(&db, 0x1010).unwrap().id();
            db.get_function_store().write().unwrap().set_signature(
                id,
                crate::program::database::function::StoredSignature {
                    return_type: crate::program::model::data::function_definition_value::SignatureDataType::BuiltIn(
                        "int".into(),
                    ),
                    parameters: vec![],
                    has_var_args: false,
                },
                SourceType::Imported,
            );
        }
        let log = analyze(&mut db);
        assert_eq!(log.to_string(), "");
        assert_eq!(symbol_names_at(&db, 0x1000)[0].0, "plain_c_function");
        assert_eq!(symbol_names_at(&db, 0x1010)[0].0, "_Z3fooi");
        assert_eq!(prototype(&db, 0x1010), "int _Z3fooi(void)");
    }

    #[test]
    fn a_vtable_is_labelled_in_its_class_and_its_pointers_are_made() {
        let Some(mut db) = program("a_vtable_is_labelled_in_its_class_and_its_pointers_are_made") else { return };
        label(&db, 0x2000, "_ZTV4Rect");
        analyze(&mut db);
        let names = symbol_names_at(&db, 0x2000);
        assert!(names.iter().any(|(n, p, _)| n == "vtable" && *p), "{names:?}");
        let row = |offset: i64| db.defined_data_at(&at(&db, offset)).map(|d| (d.length(), d.data_type().get_name()));
        assert_eq!(row(0x2000).map(|r| r.0), Some(8));
        assert_eq!(row(0x2008).map(|r| r.0), Some(8));
        // the zero words are not pointers
        assert!(row(0x2010).is_none());
    }

    #[test]
    fn a_typeinfo_name_becomes_a_string_labelled_in_its_namespace() {
        let Some(mut db) = program("a_typeinfo_name_becomes_a_string_labelled_in_its_namespace") else { return };
        // `4Rect\0` at 0x2010
        {
            let memory = db.get_memory();
            let mut memory = memory.write().unwrap();
            let _ = crate::program::model::mem::memory::Memory::set_bytes(&mut *memory, &at(&db, 0x2010), b"4Rect\0");
        }
        label(&db, 0x2010, "_ZTS4Rect");
        analyze(&mut db);
        let names = symbol_names_at(&db, 0x2010);
        assert!(names.iter().any(|(n, p, _)| n == "typeinfo-name" && *p), "{names:?}");
    }

    #[test]
    fn running_twice_changes_nothing_more() {
        let Some(mut db) = program("running_twice_changes_nothing_more") else { return };
        label(&db, 0x1000, "_ZN3geo4RectC2Eiii");
        create_function(&db, 0x1000);
        analyze(&mut db);
        let before = (symbol_names_at(&db, 0x1000), prototype(&db, 0x1000));
        let mut analyzer = GnuDemanglerAnalyzer::new();
        run_added(&mut analyzer, &mut db, None);
        assert_eq!((symbol_names_at(&db, 0x1000), prototype(&db, 0x1000)), before);
    }

    #[test]
    fn a_non_virtual_thunk_is_demangled_into_the_class_of_the_function_it_thunks() {
        let Some(mut db) = x86_program(
            "a_non_virtual_thunk_is_demangled_into_the_class_of_the_function_it_thunks",
            &[Block {
                name: ".text",
                start: 0x1000,
                // 0x1000: ret; 0x1010: ret; 0x1020: jmp 0x1010
                bytes: &{
                    let mut code = vec![0xccu8; 0x40];
                    code[0x00] = 0xc3;
                    code[0x10] = 0xc3;
                    code[0x20..0x25].copy_from_slice(&[0xe9, 0xeb, 0xff, 0xff, 0xff]);
                    code
                },
                execute: true,
            }],
        ) else {
            return;
        };
        label(&db, 0x1010, "_ZN6Widget4nameEv");
        create_function(&db, 0x1010);
        label(&db, 0x1020, "_ZThn16_N6Widget4nameEv");
        crate::app::plugin::core::analysis::test_support::disassemble(&db, 0x1020);
        create_function(&db, 0x1020);
        let log = analyze(&mut db);
        assert_eq!(log.to_string(), "");
        let names = symbol_names_at(&db, 0x1020);
        let (name, _, parent) = names.iter().find(|(_, primary, _)| *primary).cloned().unwrap();
        assert_eq!(name, "name");
        let symbols = db.get_symbol_table();
        let symbols = symbols.read().unwrap();
        assert_eq!(symbols.get_symbol(parent).unwrap().unwrap().get_name(), "Widget");
    }
}
