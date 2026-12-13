//! Port of `ghidra.app.plugin.core.analysis.DecompilerCallConventionAnalyzer` ("Call Convention
//! ID"): uses the decompiler to figure out the calling convention of functions whose is unknown.
//! The work, per function, is [`DecompilerParallelConventionAnalysisCmd`].
//!
//! # Enablement
//!
//! On by default (`setDefaultEnablement(true)`). It can analyze a program only when the compiler
//! spec has more than one calling convention (with one, that one is always used, so there is
//! nothing to identify).
//!
//! # Which functions
//!
//! A function with an **unknown** calling convention that is not a thunk, inline or external,
//! and that either has a **defined (not `undefined`) parameter type** or a non-default
//! signature within a namespace (a function symbol whose parent namespace is not the global one:
//! the demangler puts functions in their namespaces); and it has no call fixups, so the "has a call fixup" exclusion never
//! excludes, and no custom storage (a function the DWARF import committed with its parameters' register storage, or whose
//! recovered prototype was committed with storage the convention would not assign, is left alone). A function that failed before carries a `WARNING`
//! bookmark and is skipped, unless the analyzer was run over the whole of memory.
//!
//! # Differences from Java
//!
//! The functions are decompiled one after another, callees first, through one in-process
//! decompiler, where Java runs the independent ones on a thread pool with a `DecompInterface`
//! each.

use crate::app::cmd::function::decompiler_parallel_convention_analysis_cmd::{
    create_decompiler_interface, DecompilerParallelConventionAnalysisCmd,
};
use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::app::services::analyzer_type::AnalyzerType;
use crate::app::util::importer::message_log::MessageLog;
use crate::framework::options::Options;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::lang::compiler_spec::{is_unknown_calling_convention, CompilerSpec};
use crate::program::model::listing::{bookmark_type, Program};
use crate::program::model::util::acyclic_call_graph_builder::AcyclicCallGraphBuilder;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// `COULD_NOT_RECOVER_CALLING_CONVENTION`: the category of the bookmark of a function whose
/// convention could not be recovered.
pub const COULD_NOT_RECOVER_CALLING_CONVENTION: &str = "Could not recover calling convention";

/// The analyzer. Port of `DecompilerCallConventionAnalyzer`.
pub struct DecompilerCallConventionAnalyzer {
    base: AbstractAnalyzerBase,
    decompiler_timeout_seconds_option: i32,
    ignore_bookmarks: bool,
}

impl DecompilerCallConventionAnalyzer {
    /// `NAME`.
    pub const NAME: &'static str = "Call Convention ID";
    /// `DESCRIPTION`.
    pub const DESCRIPTION: &'static str = "Uses decompiler to figure out unknown calling conventions.";
    /// `OPTION_NAME_DECOMPILER_TIMEOUT_SECS`.
    pub const OPTION_NAME_DECOMPILER_TIMEOUT_SECS: &'static str = "Analysis Decompiler Timeout (sec)";
    /// `OPTION_DEFAULT_DECOMPILER_TIMEOUT_SECS`.
    pub const OPTION_DEFAULT_DECOMPILER_TIMEOUT_SECS: i32 = 60;

    /// `DecompilerCallConventionAnalyzer()`: a function-signatures analyzer that runs after
    /// function ID analysis (`FUNCTION_ID_ANALYSIS.after().after().after()`), on by default, with
    /// one-time analysis.
    pub fn new() -> Self {
        let mut base = AbstractAnalyzerBase::new(Self::NAME, Self::DESCRIPTION, AnalyzerType::FunctionSignaturesAnalyzer);
        base.set_priority(AnalysisPriority::function_id_analysis().after().after().after());
        base.set_default_enablement(true);
        base.set_supports_one_time_analysis(true);
        DecompilerCallConventionAnalyzer {
            base,
            decompiler_timeout_seconds_option: Self::OPTION_DEFAULT_DECOMPILER_TIMEOUT_SECS,
            ignore_bookmarks: false,
        }
    }

    /// The "Analysis Decompiler Timeout (sec)" option's current value.
    pub fn decompiler_timeout_seconds(&self) -> i32 {
        self.decompiler_timeout_seconds_option
    }

    /// `findLocations`: the entry points of the functions in `set` whose calling convention is
    /// to be identified (see the module documentation).
    ///
    /// # Errors
    /// [`CancelledException`] when the monitor is cancelled.
    pub fn find_locations(
        &self,
        program: &ProgramDB,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
    ) -> Result<AddressSet, CancelledException> {
        let mut function_entries = AddressSet::new();
        let store = program.get_function_store();
        let functions = store.read().unwrap_or_else(|p| p.into_inner());
        let bookmarks = program.get_bookmark_store();
        let bookmarks = bookmarks.read().unwrap_or_else(|p| p.into_inner());
        for function in functions.functions() {
            if !set.contains(function.entry()) {
                continue;
            }
            monitor.check_cancelled()?;
            // must not be a bookmark here, and paying attention to bookmarks
            if !self.ignore_bookmarks
                && bookmarks.get_bookmark(function.entry(), bookmark_type::WARNING, COULD_NOT_RECOVER_CALLING_CONVENTION).is_some()
            {
                continue;
            }
            // must not be thunk or inline
            if function.is_thunk() || function.is_inline() || function.is_external() {
                continue;
            }
            // must be an unknown signature
            if !is_unknown_calling_convention(function.calling_convention()) {
                continue;
            }
            // don't touch custom storage
            if functions.has_custom_variable_storage(function.id()) {
                continue;
            }
            // `function.getSignature().getArguments()` holds the auto-parameters too: the hidden return pointer is
            // a pointer, a defined type
            if functions.has_hidden_return_pointer(function.id())
                || Self::has_defined_parameter_types(function.own_signature())
                || Self::has_non_default_signature_in_namespace(program, function)
            {
                function_entries.add_address(function.entry());
            }
        }
        Ok(function_entries)
    }

    /// `function.getSignatureSource() != SourceType.DEFAULT && !function.getParentNamespace().isGlobal()`:
    /// a signature somebody applied (the demangler's, for one) to a function whose symbol lies in a
    /// namespace.
    fn has_non_default_signature_in_namespace(
        program: &ProgramDB,
        function: &crate::program::database::function::FunctionRecord,
    ) -> bool {
        use crate::program::model::symbol::{Symbol, SymbolTable, GLOBAL_NAMESPACE_ID};
        if function.own_signature_source() == crate::program::model::symbol::SourceType::Default {
            return false;
        }
        let Some(symbol_id) = function.symbol_id() else { return false };
        let symbols = program.get_symbol_table();
        let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
        symbols
            .get_symbol(symbol_id)
            .ok()
            .flatten()
            .is_some_and(|symbol| symbol.get_parent_id() != GLOBAL_NAMESPACE_ID)
    }

    /// `hasDefinedParameterTypes`: a parameter whose type is not the default or an `undefined`.
    fn has_defined_parameter_types(signature: Option<&crate::program::database::function::StoredSignature>) -> bool {
        signature.is_some_and(|signature| signature.parameters.iter().any(|p| !p.data_type.is_undefined()))
    }

    /// `runDecompilerAnalysis`.
    fn run_decompiler_analysis(
        &self,
        program: &ProgramDB,
        function_entries: &AddressSet,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        monitor.initialize(function_entries.num_addresses() as i64);
        monitor.set_message(&format!("{} - creating dependency graph...", Self::NAME));
        let graph = AcyclicCallGraphBuilder::new(program, function_entries, true).get_dependency_graph(monitor)?;
        if graph.is_empty() {
            return Ok(());
        }
        let decompiler = match create_decompiler_interface(program) {
            Ok(decompiler) => decompiler,
            // Java logs "Unexpected exception"; nothing can be decompiled
            Err(_) => return Ok(()),
        };
        monitor.set_message(&format!("{} - analyzing call conventions...", Self::NAME));
        let order = graph.bottom_up_order();
        monitor.initialize(order.len() as i64);
        for entry in &order {
            monitor.check_cancelled()?;
            let name = program.function_name_at(entry).unwrap_or_default();
            monitor.set_message(&format!("{} - decompile {name}", Self::NAME));
            self.perform_convention_analysis(program, &decompiler, entry, monitor);
            monitor.increment_progress(1);
        }
        Ok(())
    }

    /// `performConventionAnalysis`: run the command; a failure is bookmarked so that it is not
    /// tried again.
    fn perform_convention_analysis(
        &self,
        program: &ProgramDB,
        decompiler: &crate::app::decompiler::DecompInterface<'_>,
        entry: &Address,
        monitor: &dyn TaskMonitor,
    ) {
        let mut cmd =
            DecompilerParallelConventionAnalysisCmd::new(entry.clone(), decompiler, self.decompiler_timeout_seconds_option);
        if !cmd.apply_to(program, monitor) {
            program.get_bookmark_store().write().unwrap_or_else(|p| p.into_inner()).set_bookmark(
                entry,
                bookmark_type::WARNING,
                COULD_NOT_RECOVER_CALLING_CONVENTION,
                cmd.get_status_msg().unwrap_or(""),
            );
        }
    }
}

impl Default for DecompilerCallConventionAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractAnalyzer for DecompilerCallConventionAnalyzer {
    fn base(&self) -> &AbstractAnalyzerBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
        &mut self.base
    }

    /// `canAnalyze`: with a single calling convention, that one is always used, so there is
    /// nothing to identify.
    fn can_analyze(&self, program: &dyn Program) -> bool {
        program.as_program_db().and_then(|db| db.basic_compiler_spec()).is_some_and(|spec| spec.get_calling_conventions().len() > 1)
    }

    fn register_options(&self, options: &mut dyn Options, _program: &dyn Program) {
        options.register_option(
            Self::OPTION_NAME_DECOMPILER_TIMEOUT_SECS,
            Box::new(self.decompiler_timeout_seconds_option),
            None,
            "Set timeout in seconds for analyzer decompiler calls.",
        );
    }

    fn options_changed(&mut self, options: &dyn Options, _program: &dyn Program) {
        self.decompiler_timeout_seconds_option =
            options.get_int(Self::OPTION_NAME_DECOMPILER_TIMEOUT_SECS, self.decompiler_timeout_seconds_option);
    }

    /// `added`: identify the calling conventions of the functions of `set`.
    fn added(
        &mut self,
        program: &mut dyn Program,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        _log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        let Some(db) = program.as_program_db() else { return Ok(true) };
        let memory = db.get_memory();
        let memory_set = memory.read().unwrap_or_else(|p| p.into_inner()).get_address_set().clone();
        self.ignore_bookmarks = set.has_same_addresses(&memory_set);
        let function_entries = self.find_locations(db, set, monitor)?;
        if function_entries.is_empty() {
            return Ok(true);
        }
        self.run_decompiler_analysis(db, &function_entries, monitor)?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{all_memory, at, disassemble, run_added, x86_program, Block};
    use crate::app::services::analyzer::Analyzer;
    use crate::program::database::function::StoredSignature;
    use crate::program::model::data::function_definition_value::{ParameterValue, SignatureDataType};
    use crate::program::model::symbol::SourceType;
    use crate::util::task::DummyMonitor;

    /// `int add(int a, int b)` compiled at -O0 (`push rbp; mov rbp, rsp; mov [rbp-4], edi; mov
    /// [rbp-8], esi; mov eax, [rbp-4]; add eax, [rbp-8]; pop rbp; ret`), at 0x1000 and 0x1020.
    fn program(test: &str) -> Option<ProgramDB> {
        const ADD_O0: [u8; 18] =
            [0x55, 0x48, 0x89, 0xe5, 0x89, 0x7d, 0xfc, 0x89, 0x75, 0xf8, 0x8b, 0x45, 0xfc, 0x03, 0x45, 0xf8, 0x5d, 0xc3];
        let program = x86_program(
            test,
            &[
                Block { name: ".text", start: 0x1000, bytes: &ADD_O0, execute: true },
                Block { name: ".text2", start: 0x1020, bytes: &ADD_O0, execute: true },
            ],
        )?;
        for (name, offset) in [("add", 0x1000), ("add2", 0x1020)] {
            let body = AddressSet::from_start_end(at(&program, offset), at(&program, offset + 0x11));
            program.create_function(name, &at(&program, offset), &body, SourceType::UserDefined).unwrap();
            disassemble(&program, offset);
        }
        Some(program)
    }

    fn typed_signature(program: &ProgramDB, offset: i64) {
        let store = program.get_function_store();
        let mut functions = store.write().unwrap();
        let id = functions.function_at(&at(program, offset)).unwrap().id();
        let parameters = vec![ParameterValue { name: "a".into(), data_type: SignatureDataType::BuiltIn("int".into()), comment: None }];
        assert!(functions.set_signature(id, StoredSignature { return_type: SignatureDataType::Default, parameters, has_var_args: false }, SourceType::UserDefined));
    }

    #[test]
    fn identity_priority_and_enablement_are_javas() {
        let analyzer = DecompilerCallConventionAnalyzer::new();
        assert_eq!(Analyzer::get_name(&analyzer), "Call Convention ID");
        assert_eq!(Analyzer::get_analysis_type(&analyzer), AnalyzerType::FunctionSignaturesAnalyzer);
        assert!(Analyzer::supports_one_time_analysis(&analyzer));
        assert_eq!(
            Analyzer::get_priority(&analyzer).priority(),
            AnalysisPriority::function_id_analysis().after().after().after().priority()
        );
        struct P;
        impl crate::framework::model::DomainObject for P {}
        impl Program for P {
            fn get_name(&self) -> String {
                String::new()
            }
            fn get_language_id(&self) -> String {
                String::new()
            }
        }
        assert!(Analyzer::get_default_enablement(&analyzer, &P));
    }

    #[test]
    fn it_can_analyze_a_program_whose_spec_has_several_conventions() {
        let Some(program) = program("it_can_analyze_a_program_whose_spec_has_several_conventions") else { return };
        let spec = program.basic_compiler_spec().expect("a compiler spec");
        let analyzer = DecompilerCallConventionAnalyzer::new();
        assert_eq!(Analyzer::can_analyze(&analyzer, &program), spec.get_calling_conventions().len() > 1);
    }

    #[test]
    fn only_a_function_with_a_defined_parameter_type_and_an_unknown_convention_is_a_location() {
        let Some(program) = program("only_a_function_with_a_defined_parameter_type_and_an_unknown_convention_is_a_location") else { return };
        let mut analyzer = DecompilerCallConventionAnalyzer::new();
        analyzer.ignore_bookmarks = true;
        let everything = all_memory(&program);
        // no signature anywhere: nothing to identify
        assert!(analyzer.find_locations(&program, &everything, &DummyMonitor).unwrap().is_empty());
        typed_signature(&program, 0x1000);
        let found = analyzer.find_locations(&program, &everything, &DummyMonitor).unwrap();
        assert_eq!(found.num_addresses(), 1);
        assert!(found.contains(&at(&program, 0x1000)));
        // a known convention is left alone
        {
            let store = program.get_function_store();
            let mut functions = store.write().unwrap();
            let id = functions.function_at(&at(&program, 0x1000)).unwrap().id();
            functions.set_calling_convention(id, Some("__stdcall"));
        }
        assert!(analyzer.find_locations(&program, &everything, &DummyMonitor).unwrap().is_empty());
    }

    #[test]
    fn a_bookmarked_function_is_skipped_unless_the_whole_memory_is_analyzed() {
        let Some(program) = program("a_bookmarked_function_is_skipped_unless_the_whole_memory_is_analyzed") else { return };
        typed_signature(&program, 0x1000);
        program.get_bookmark_store().write().unwrap().set_bookmark(
            &at(&program, 0x1000),
            bookmark_type::WARNING,
            COULD_NOT_RECOVER_CALLING_CONVENTION,
            "failed before",
        );
        let mut analyzer = DecompilerCallConventionAnalyzer::new();
        let everything = all_memory(&program);
        analyzer.ignore_bookmarks = false;
        assert!(analyzer.find_locations(&program, &everything, &DummyMonitor).unwrap().is_empty());
        analyzer.ignore_bookmarks = true;
        assert_eq!(analyzer.find_locations(&program, &everything, &DummyMonitor).unwrap().num_addresses(), 1);
    }

    #[test]
    fn running_it_sets_the_convention_the_decompiler_finds_and_keeps_the_signature_source() {
        let Some(mut program) = program("running_it_sets_the_convention_the_decompiler_finds_and_keeps_the_signature_source") else { return };
        typed_signature(&program, 0x1000);
        let mut analyzer = DecompilerCallConventionAnalyzer::new();
        assert!(run_added(&mut analyzer, &mut program, None));
        let store = program.get_function_store();
        let functions = store.read().unwrap();
        let add = functions.function_at(&at(&program, 0x1000)).unwrap();
        let convention = add.calling_convention().expect("a convention was set");
        assert!(program.basic_compiler_spec().unwrap().get_calling_convention(convention).is_some());
        assert_eq!(add.own_signature_source(), SourceType::UserDefined, "a user's signature stays the user's");
        // the function with no typed parameter was not touched
        assert!(functions.function_at(&at(&program, 0x1020)).unwrap().calling_convention().is_none());
    }

    #[test]
    fn a_function_with_no_signature_source_gets_the_analysis_one() {
        let Some(mut program) = program("a_function_with_no_signature_source_gets_the_analysis_one") else { return };
        typed_signature(&program, 0x1000);
        {
            let store = program.get_function_store();
            let mut functions = store.write().unwrap();
            let id = functions.function_at(&at(&program, 0x1000)).unwrap().id();
            functions.set_signature_source(id, SourceType::Default);
        }
        let mut analyzer = DecompilerCallConventionAnalyzer::new();
        assert!(run_added(&mut analyzer, &mut program, None));
        let store = program.get_function_store();
        let functions = store.read().unwrap();
        let add = functions.function_at(&at(&program, 0x1000)).unwrap();
        assert!(add.calling_convention().is_some());
        assert_eq!(add.own_signature_source(), SourceType::Analysis);
    }
}
