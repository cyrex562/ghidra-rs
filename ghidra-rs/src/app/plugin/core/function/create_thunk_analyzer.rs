//! Port of `ghidra.app.plugin.core.function.CreateThunkAnalyzer`: creates thunk functions early,
//! at call destinations that are thunks.
//!
//! The Java class extends `FunctionAnalyzer` and keeps its constructor's name, description and
//! analyzer type, so it is also named "Subroutine References"; it differs in its priority
//! (`BLOCK_ANALYSIS.after().after()`), in creating only thunks (the `Create Thunks Early` option,
//! default on) and in doing nothing when that option is off. The shared body is
//! [`FunctionAnalyzer::create_functions_at_calls`].

use crate::app::plugin::core::function::function_analyzer::FunctionAnalyzer;
use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::app::services::analyzer_type::AnalyzerType;
use crate::app::util::importer::message_log::MessageLog;
use crate::framework::options::Options;
use crate::program::model::address::AddressSetView;
use crate::program::model::listing::Program;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// The analyzer. Port of `CreateThunkAnalyzer`.
pub struct CreateThunkAnalyzer {
    base: AbstractAnalyzerBase,
    create_only_thunks: bool,
}

impl CreateThunkAnalyzer {
    /// `CreateThunkAnalyzer.FIND_THUNKS_STARTS_MSG`.
    pub const FIND_THUNKS_STARTS_MSG: &'static str = "Create Thunks : ";
    /// `CreateThunkAnalyzer.OPTION_NAME_CREATE_THUNKS_EARLY`.
    pub const OPTION_NAME_CREATE_THUNKS_EARLY: &'static str = "Create Thunks Early";
    const OPTION_DESCRIPTION_CREATE_THUNKS_EARLY: &'static str =
        "If checked, create thunk functions early in analysis flow.";
    const OPTION_DEFAULT_CREATE_THUNKS_EARLY_ENABLED: bool = true;

    /// `CreateThunkAnalyzer()`.
    pub fn new() -> Self {
        let mut base = AbstractAnalyzerBase::new(
            FunctionAnalyzer::NAME,
            FunctionAnalyzer::DESCRIPTION,
            AnalyzerType::InstructionAnalyzer,
        );
        base.set_priority(AnalysisPriority::block_analysis().after().after());
        base.set_default_enablement(true);
        CreateThunkAnalyzer { base, create_only_thunks: Self::OPTION_DEFAULT_CREATE_THUNKS_EARLY_ENABLED }
    }
}

impl Default for CreateThunkAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractAnalyzer for CreateThunkAnalyzer {
    fn base(&self) -> &AbstractAnalyzerBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
        &mut self.base
    }

    fn register_options(&self, options: &mut dyn Options, _program: &dyn Program) {
        options.register_option(
            Self::OPTION_NAME_CREATE_THUNKS_EARLY,
            Box::new(self.create_only_thunks),
            None,
            Self::OPTION_DESCRIPTION_CREATE_THUNKS_EARLY,
        );
    }

    fn options_changed(&mut self, options: &dyn Options, _program: &dyn Program) {
        self.create_only_thunks = options.get_boolean(Self::OPTION_NAME_CREATE_THUNKS_EARLY, self.create_only_thunks);
    }

    fn added(
        &mut self,
        program: &mut dyn Program,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        _log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        if !self.create_only_thunks {
            return Ok(true);
        }
        let Some(program) = program.as_program_db() else { return Ok(false) };
        Ok(FunctionAnalyzer::create_functions_at_calls(program, set, monitor, true, Self::FIND_THUNKS_STARTS_MSG))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{disassemble, function, function_entries, run_added};
    use crate::app::plugin::core::function::function_analyzer::call_graph_program;
    use crate::app::services::analyzer::Analyzer;

    #[test]
    fn it_runs_early_under_the_name_of_the_function_analyzer() {
        let analyzer = CreateThunkAnalyzer::new();
        let analyzer: &dyn Analyzer = &analyzer;
        assert_eq!(analyzer.get_name(), "Subroutine References");
        assert_eq!(analyzer.get_analysis_type(), AnalyzerType::InstructionAnalyzer);
        // BLOCK_ANALYSIS.after().after()
        assert_eq!(analyzer.get_priority().priority(), 202);
    }

    #[test]
    fn only_call_destinations_that_are_thunks_get_functions() {
        let Some(mut program) = call_graph_program("only_call_destinations_that_are_thunks_get_functions") else { return };
        disassemble(&program, 0x1000);
        let mut analyzer = CreateThunkAnalyzer::new();
        assert!(run_added(&mut analyzer, &mut program, None));
        // 0x1020 jumps to 0x1030; 0x1010 is not a thunk
        assert_eq!(function_entries(&program), vec![0x1020, 0x1030]);
        assert!(function(&program, 0x1020).unwrap().is_thunk());
        assert_eq!(function(&program, 0x1020).unwrap().thunk_target(), function(&program, 0x1030).map(|f| f.id()));
    }

    #[test]
    fn nothing_is_created_when_thunks_are_not_created_early() {
        let Some(mut program) = call_graph_program("nothing_is_created_when_thunks_are_not_created_early") else { return };
        disassemble(&program, 0x1000);
        let mut analyzer = CreateThunkAnalyzer::new();
        analyzer.create_only_thunks = false;
        assert!(run_added(&mut analyzer, &mut program, None));
        assert!(function_entries(&program).is_empty());
    }
}
