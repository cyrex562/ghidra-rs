//! Port of `ghidra.app.analyzers.FunctionStartPostAnalyzer` ("Function Start Search After
//! Code"): the instruction analyzer that runs the function start search after code is defined,
//! for the patterns whose match must follow code or data (`after="function"`, `"instruction"`,
//! `"defined"`, ...).

use crate::app::analyzers::function_start_analyzer::{FunctionStartAnalyzer, NAME};
use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::app::services::analyzer_type::AnalyzerType;
use crate::app::util::importer::message_log::MessageLog;
use crate::framework::options::Options;
use crate::program::model::address::AddressSetView;
use crate::program::model::listing::Program;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// The analyzer. Port of `FunctionStartPostAnalyzer`.
pub struct FunctionStartPostAnalyzer {
    inner: FunctionStartAnalyzer,
}

impl FunctionStartPostAnalyzer {
    /// `FUNCTION_START_POST_SEARCH`.
    pub const FUNCTION_START_POST_SEARCH: &'static str = "Function Start Post Search";

    /// `FunctionStartPostAnalyzer()`: an instruction analyzer named "Function Start Search After
    /// Code", running two priorities before data type propagation, not usable as a one-time
    /// analysis.
    pub fn new() -> Self {
        let mut inner = FunctionStartAnalyzer::with_name(&format!("{NAME} After Code"), AnalyzerType::InstructionAnalyzer);
        inner.base_mut().set_supports_one_time_analysis(false);
        inner.base_mut().set_priority(AnalysisPriority::data_type_propagation().before().before());
        FunctionStartPostAnalyzer { inner }
    }

    /// The function start analyzer this one is built on.
    pub fn function_start_analyzer(&self) -> &FunctionStartAnalyzer {
        &self.inner
    }

    /// The function start analyzer this one is built on, mutably: for `set_explicit_state` and
    /// `clear_explicit_state`, which Java's subclasses inherit.
    pub fn function_start_analyzer_mut(&mut self) -> &mut FunctionStartAnalyzer {
        &mut self.inner
    }
}

impl Default for FunctionStartPostAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractAnalyzer for FunctionStartPostAnalyzer {
    fn base(&self) -> &AbstractAnalyzerBase {
        self.inner.base()
    }

    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
        self.inner.base_mut()
    }

    fn added(
        &mut self,
        program: &mut dyn Program,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        self.inner.added_impl(program, set, monitor, log)
    }

    fn can_analyze(&self, program: &dyn Program) -> bool {
        if !self.inner.can_analyze_program(program) {
            return false;
        }
        if self.inner.initialize(program).is_none() {
            return false;
        }
        self.inner.has_code_constraints() || self.inner.has_data_constraints()
    }

    fn register_options(&self, options: &mut dyn Options, _program: &dyn Program) {
        self.inner.register_options_impl(options);
    }

    fn options_changed(&mut self, options: &dyn Options, _program: &dyn Program) {
        self.inner.options_changed_impl(options);
    }
}
