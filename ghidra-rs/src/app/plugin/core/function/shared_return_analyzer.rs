//! Port of `ghidra.app.plugin.core.function.SharedReturnAnalyzer` ("Shared Return Calls"):
//! identifies functions to which jump references exist and converts the associated branching
//! instruction flow to a CALL-RETURN. The work is [`SharedReturnAnalysisCmd`].
//!
//! This is the *function* analyzer, run when functions are created; [`SharedReturnJumpAnalyzer`]
//! (its Java subclass, which has the same name so the options appear once) is the instruction
//! analyzer that finds the jumps to existing functions in new code, and holds one of these.
//!
//! # Divergences
//!
//! * `getDefaultEnablement` also stores the language's "contiguous functions only" setting in the
//!   analyzer; here that field is atomic, since the method takes `&self`.
//! * `HelpLocation`s are not ported (the options carry none).
//!
//! [`SharedReturnJumpAnalyzer`]: crate::app::plugin::core::function::shared_return_jump_analyzer::SharedReturnJumpAnalyzer

use std::sync::atomic::{AtomicBool, Ordering};

use crate::app::cmd::analysis::shared_return_analysis_cmd::SharedReturnAnalysisCmd;
use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::app::services::analyzer_type::AnalyzerType;
use crate::app::util::importer::message_log::MessageLog;
use crate::format::golang::rtti::go_rtti_mapper::is_golang_program;
use crate::framework::options::Options;
use crate::program::model::address::AddressSetView;
use crate::program::model::lang::Language;
use crate::program::model::lang::ghidra_language_property_keys::{
    ENABLE_ASSUME_CONTIGUOUS_FUNCTIONS_ONLY, ENABLE_SHARED_RETURN_ANALYSIS,
};
use crate::program::model::listing::Program;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// The analyzer. Port of `SharedReturnAnalyzer`.
pub struct SharedReturnAnalyzer {
    base: AbstractAnalyzerBase,
    assume_contiguous_functions: AtomicBool,
    consider_conditional_branches: bool,
}

impl SharedReturnAnalyzer {
    /// `SharedReturnAnalyzer.NAME`.
    pub const NAME: &'static str = "Shared Return Calls";
    /// `SharedReturnAnalyzer.DESCRIPTION`.
    pub const DESCRIPTION: &'static str = "Converts branches to calls, followed by an immediate return, when the destination is a function.  Since this analysis is triggered by the creation of the destination function, the one-shot analysis action can be used if functions were created while this analyzer was disabled or not present.";
    /// `OPTION_NAME_ASSUME_CONTIGUOUS_FUNCTIONS`.
    pub const OPTION_NAME_ASSUME_CONTIGUOUS_FUNCTIONS: &'static str = "Assume Contiguous Functions Only";
    /// `OPTION_NAME_CONSIDER_CONDITIONAL_BRANCHES_FUNCTIONS`.
    pub const OPTION_NAME_CONSIDER_CONDITIONAL_BRANCHES_FUNCTIONS: &'static str = "Allow Conditional Jumps";
    const OPTION_DESCRIPTION_ASSUME_CONTIGUOUS_FUNCTIONS: &'static str = "Signals to assume all function bodies are contiguous and all jumps across other functions should be treated as a call-return.";
    const OPTION_DESCRIPTION_CONSIDER_CONDITIONAL_BRANCHES_FUNCTIONS: &'static str =
        "Signals to allow conditional jumps to be consider for shared return jumps to other functions.";
    const OPTION_DEFAULT_ASSUME_CONTIGUOUS_FUNCTIONS_ENABLED: bool = true;
    const OPTION_DEFAULT_CONSIDER_CONDITIONAL_BRANCHES_ENABLED: bool = false;

    /// `SharedReturnAnalyzer()`: a function analyzer.
    pub fn new() -> Self {
        Self::with_type(Self::NAME, Self::DESCRIPTION, AnalyzerType::FunctionAnalyzer)
    }

    /// `SharedReturnAnalyzer(String, String, AnalyzerType)`: runs just before the function
    /// analyzers (`CODE_ANALYSIS.before().before()`) and supports one-time analysis.
    pub fn with_type(name: &str, description: &str, analyzer_type: AnalyzerType) -> Self {
        let mut base = AbstractAnalyzerBase::new(name, description, analyzer_type);
        base.set_priority(AnalysisPriority::code_analysis().before().before());
        base.set_supports_one_time_analysis(true);
        SharedReturnAnalyzer {
            base,
            assume_contiguous_functions: AtomicBool::new(Self::OPTION_DEFAULT_ASSUME_CONTIGUOUS_FUNCTIONS_ENABLED),
            consider_conditional_branches: Self::OPTION_DEFAULT_CONSIDER_CONDITIONAL_BRANCHES_ENABLED,
        }
    }

    /// Whether the analyzer assumes functions are contiguous (the option, or the language's
    /// setting once `get_default_enablement` has run).
    pub fn assume_contiguous_functions(&self) -> bool {
        self.assume_contiguous_functions.load(Ordering::Relaxed)
    }

    /// Whether conditional jumps are considered shared returns.
    pub fn consider_conditional_branches(&self) -> bool {
        self.consider_conditional_branches
    }
}

impl Default for SharedReturnAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractAnalyzer for SharedReturnAnalyzer {
    fn base(&self) -> &AbstractAnalyzerBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
        &mut self.base
    }

    fn added(
        &mut self,
        program: &mut dyn Program,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        _log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        let Some(program) = program.as_program_db() else { return Ok(false) };
        let cmd = SharedReturnAnalysisCmd::new(set, self.assume_contiguous_functions(), self.consider_conditional_branches);
        cmd.apply(program, monitor);
        Ok(true)
    }

    /// `getDefaultEnablement`: the language's `enableSharedReturnAnalysis` property (true unless
    /// it says otherwise), but never for a Go program. As a side effect the language's
    /// `enableContiguousFunctionsOnly` property replaces the contiguous-functions default.
    fn get_default_enablement(&self, program: &dyn Program) -> bool {
        let Some(db) = program.as_program_db() else { return true };
        let language = db.get_language();
        let mut shared_return_enabled = language.get_property_as_boolean(ENABLE_SHARED_RETURN_ANALYSIS, true);
        if is_golang_program(program) {
            shared_return_enabled = false;
        }

        // If the language (in the .pspec file) overrides this setting, use that value
        let contiguous_functions_enabled = language
            .get_property_as_boolean(ENABLE_ASSUME_CONTIGUOUS_FUNCTIONS_ONLY, self.assume_contiguous_functions());
        self.assume_contiguous_functions.store(contiguous_functions_enabled, Ordering::Relaxed);

        shared_return_enabled
    }

    fn register_options(&self, options: &mut dyn Options, _program: &dyn Program) {
        options.register_option(
            Self::OPTION_NAME_ASSUME_CONTIGUOUS_FUNCTIONS,
            Box::new(self.assume_contiguous_functions()),
            None,
            Self::OPTION_DESCRIPTION_ASSUME_CONTIGUOUS_FUNCTIONS,
        );
        options.register_option(
            Self::OPTION_NAME_CONSIDER_CONDITIONAL_BRANCHES_FUNCTIONS,
            Box::new(self.consider_conditional_branches),
            None,
            Self::OPTION_DESCRIPTION_CONSIDER_CONDITIONAL_BRANCHES_FUNCTIONS,
        );
    }

    fn options_changed(&mut self, options: &dyn Options, _program: &dyn Program) {
        let assume = options.get_boolean(Self::OPTION_NAME_ASSUME_CONTIGUOUS_FUNCTIONS, self.assume_contiguous_functions());
        self.assume_contiguous_functions.store(assume, Ordering::Relaxed);
        self.consider_conditional_branches = options
            .get_boolean(Self::OPTION_NAME_CONSIDER_CONDITIONAL_BRANCHES_FUNCTIONS, self.consider_conditional_branches);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{
        analyze, at, disassemble, function, function_entries, run_added, x86_program, Block,
    };
    use crate::app::plugin::core::function::shared_return_jump_analyzer::SharedReturnJumpAnalyzer;
    use crate::app::cmd::function::create_function_cmd::CreateFunctionCmd;
    use crate::app::services::analyzer::Analyzer;
    use crate::program::database::program_db::ProgramDB;
    use crate::program::model::address::AddressSet;
    use crate::program::model::listing::FlowOverride;
    use crate::program::model::symbol::{RefType, Reference};
    use crate::util::task::DummyMonitor;

    #[test]
    fn it_is_the_shared_return_calls_function_analyzer() {
        let analyzer = SharedReturnAnalyzer::new();
        let analyzer: &dyn Analyzer = &analyzer;
        assert_eq!(analyzer.get_name(), "Shared Return Calls");
        assert_eq!(analyzer.get_analysis_type(), AnalyzerType::FunctionAnalyzer);
        // CODE_ANALYSIS.before().before()
        assert_eq!(analyzer.get_priority().priority(), 398);
        assert!(analyzer.supports_one_time_analysis());
    }

    #[test]
    fn the_jump_analyzer_shares_the_name_and_runs_on_instructions() {
        let analyzer = SharedReturnJumpAnalyzer::new();
        let analyzer: &dyn Analyzer = &analyzer;
        assert_eq!(analyzer.get_name(), "Shared Return Calls");
        assert_eq!(analyzer.get_description(), SharedReturnAnalyzer::DESCRIPTION);
        assert_eq!(analyzer.get_analysis_type(), AnalyzerType::InstructionAnalyzer);
        assert_eq!(analyzer.get_priority().priority(), 398);
        assert!(!analyzer.supports_one_time_analysis());
    }

    #[test]
    fn the_defaults_are_contiguous_functions_and_no_conditional_jumps() {
        let analyzer = SharedReturnAnalyzer::new();
        assert!(analyzer.assume_contiguous_functions());
        assert!(!analyzer.consider_conditional_branches());
    }

    #[test]
    fn it_is_enabled_by_default_for_x86() {
        let Some(program) = x86_program("it_is_enabled_by_default_for_x86", &[]) else { return };
        let analyzer = SharedReturnAnalyzer::new();
        let analyzer: &dyn Analyzer = &analyzer;
        assert!(analyzer.get_default_enablement(&program));
        let jump = SharedReturnJumpAnalyzer::new();
        let jump: &dyn Analyzer = &jump;
        assert!(jump.get_default_enablement(&program));
        assert!(analyzer.can_analyze(&program));
    }

    /// ```text
    /// 0x1000 A: push rbp; jmp 0x1020      0x1010 B: ret      0x1020 C: nop; ret
    /// 0x1030 D: jmp 0x1020
    /// ```
    fn jumping_program(test: &str) -> Option<ProgramDB> {
        let mut code = vec![0xccu8; 0x100];
        for (offset, bytes) in [
            (0x00, &[0x55, 0xe9, 0x1a, 0x00, 0x00, 0x00][..]),
            (0x10, &[0xc3]),
            (0x20, &[0x90, 0xc3]),
            (0x30, &[0xe9, 0xeb, 0xff, 0xff, 0xff]),
        ] {
            code[offset..offset + bytes.len()].copy_from_slice(bytes);
        }
        x86_program(test, &[Block { name: ".text", start: 0x1000, bytes: &code, execute: true }])
    }

    fn flow_types(program: &ProgramDB, offset: i64) -> Vec<RefType> {
        program
            .get_reference_store()
            .read()
            .unwrap()
            .flow_references_from(&at(program, offset))
            .iter()
            .map(|r| r.reference_type())
            .collect()
    }

    #[test]
    fn the_function_analyzer_converts_the_jumps_to_the_functions_it_is_told_of() {
        let Some(mut program) = jumping_program("the_function_analyzer_converts_the_jumps_to_the_functions_it_is_told_of")
        else {
            return;
        };
        for entry in [0x1000, 0x1030] {
            disassemble(&program, entry);
        }
        for entry in [0x1020, 0x1010, 0x1000, 0x1030] {
            CreateFunctionCmd::for_entry(at(&program, entry)).apply(&program, &DummyMonitor);
        }
        assert!(function(&program, 0x1030).unwrap().is_thunk());

        let mut analyzer = SharedReturnAnalyzer::new();
        let only_c = AddressSet::from_address(at(&program, 0x1020));
        assert!(run_added(&mut analyzer, &mut program, Some(&only_c)));

        // the jump in A is a shared return; D is a thunk and stays a jump
        assert_eq!(flow_types(&program, 0x1001), vec![RefType::UnconditionalCall]);
        assert_eq!(flow_types(&program, 0x1030), vec![RefType::UnconditionalJump]);
    }

    #[test]
    fn the_jump_analyzer_finds_the_jumps_to_functions_in_new_code() {
        let Some(mut program) = jumping_program("the_jump_analyzer_finds_the_jumps_to_functions_in_new_code") else {
            return;
        };
        disassemble(&program, 0x1000);
        for entry in [0x1020, 0x1010, 0x1000] {
            CreateFunctionCmd::for_entry(at(&program, entry)).apply(&program, &DummyMonitor);
        }

        // new code at A only: its jump goes to a function
        let mut analyzer = SharedReturnJumpAnalyzer::new();
        let a_only = AddressSet::from_start_end(at(&program, 0x1000), at(&program, 0x1005));
        assert!(run_added(&mut analyzer, &mut program, Some(&a_only)));
        assert_eq!(flow_types(&program, 0x1001), vec![RefType::UnconditionalCall]);
    }

    #[test]
    fn the_jump_analyzer_ignores_jumps_outside_the_new_code() {
        let Some(mut program) = jumping_program("the_jump_analyzer_ignores_jumps_outside_the_new_code") else { return };
        disassemble(&program, 0x1000);
        for entry in [0x1020, 0x1010, 0x1000] {
            CreateFunctionCmd::for_entry(at(&program, entry)).apply(&program, &DummyMonitor);
        }
        let mut analyzer = SharedReturnJumpAnalyzer::new();
        let elsewhere = AddressSet::from_start_end(at(&program, 0x1010), at(&program, 0x1011));
        assert!(run_added(&mut analyzer, &mut program, Some(&elsewhere)));
        assert_eq!(flow_types(&program, 0x1001), vec![RefType::UnconditionalJump]);
    }

    #[test]
    fn running_the_analyzers_in_a_manager_converts_the_shared_return_jump() {
        let Some(mut program) = jumping_program("running_the_analyzers_in_a_manager_converts_the_shared_return_jump")
        else {
            return;
        };
        disassemble(&program, 0x1000);
        for entry in [0x1020, 0x1010, 0x1000] {
            CreateFunctionCmd::for_entry(at(&program, entry)).apply(&program, &DummyMonitor);
        }
        let analyzers: Vec<Box<dyn Analyzer>> =
            vec![Box::new(SharedReturnAnalyzer::new()), Box::new(SharedReturnJumpAnalyzer::new())];

        let manager = analyze(&mut program, analyzers);

        assert_eq!(flow_types(&program, 0x1001), vec![RefType::UnconditionalCall]);
        assert_eq!(function_entries(&program), vec![0x1000, 0x1010, 0x1020]);
        assert_eq!(manager.get_timed_tasks(), ["Shared Return Calls"]);
        let flow = program.get_listing_store().read().unwrap().instruction_at(&at(&program, 0x1001)).map(|id| {
            program.get_listing_store().read().unwrap().record(id).flow_override()
        });
        assert_eq!(flow, Some(FlowOverride::CallReturn));
    }

    /// Boolean options held in a map.
    #[derive(Default)]
    struct BooleanOptions(std::collections::BTreeMap<String, bool>);

    impl Options for BooleanOptions {
        fn register_option(
            &mut self,
            option_name: &str,
            default_value: Box<dyn std::any::Any>,
            _help: Option<Box<dyn crate::framework::seam_stubs::HelpLocation>>,
            _description: &str,
        ) {
            let default = *default_value.downcast::<bool>().expect("a boolean option");
            self.0.insert(option_name.to_string(), default);
        }

        fn get_boolean(&self, option_name: &str, default_value: bool) -> bool {
            self.0.get(option_name).copied().unwrap_or(default_value)
        }
    }

    #[test]
    fn the_options_are_registered_and_read_back() {
        let Some(program) = x86_program("the_options_are_registered_and_read_back", &[]) else { return };
        let mut options = BooleanOptions::default();
        let mut analyzer = SharedReturnAnalyzer::new();
        AbstractAnalyzer::register_options(&analyzer, &mut options, &program);
        assert_eq!(
            options.0.iter().map(|(k, v)| (k.as_str(), *v)).collect::<Vec<_>>(),
            [("Allow Conditional Jumps", false), ("Assume Contiguous Functions Only", true)]
        );

        options.0.insert(SharedReturnAnalyzer::OPTION_NAME_ASSUME_CONTIGUOUS_FUNCTIONS.to_string(), false);
        options.0.insert(SharedReturnAnalyzer::OPTION_NAME_CONSIDER_CONDITIONAL_BRANCHES_FUNCTIONS.to_string(), true);
        AbstractAnalyzer::options_changed(&mut analyzer, &options, &program);
        assert!(!analyzer.assume_contiguous_functions());
        assert!(analyzer.consider_conditional_branches());
    }
}
