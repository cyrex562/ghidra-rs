//! Port of `ghidra.app.analyzers.FunctionStartDataPostAnalyzer` ("Function Start Search After
//! Data"): the data analyzer that runs the function start search after data is defined, for the
//! patterns whose match must follow data (`after="data"`, `"pointer"`, `"defined"`).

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

/// The analyzer. Port of `FunctionStartDataPostAnalyzer`.
pub struct FunctionStartDataPostAnalyzer {
    inner: FunctionStartAnalyzer,
}

impl FunctionStartDataPostAnalyzer {
    /// `FUNCTION_START_POST_SEARCH`.
    pub const FUNCTION_START_POST_SEARCH: &'static str = "Function Start Post Search";

    /// `FunctionStartDataPostAnalyzer()`: a data analyzer named "Function Start Search After
    /// Data", running two priorities before data type propagation, not usable as a one-time
    /// analysis.
    pub fn new() -> Self {
        let mut inner = FunctionStartAnalyzer::with_name(&format!("{NAME} After Data"), AnalyzerType::DataAnalyzer);
        inner.base_mut().set_supports_one_time_analysis(false);
        inner.base_mut().set_priority(AnalysisPriority::data_type_propagation().before().before());
        FunctionStartDataPostAnalyzer { inner }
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

impl Default for FunctionStartDataPostAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractAnalyzer for FunctionStartDataPostAnalyzer {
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
        self.inner.has_data_constraints()
    }

    fn register_options(&self, options: &mut dyn Options, _program: &dyn Program) {
        self.inner.register_options_impl(options);
    }

    fn options_changed(&mut self, options: &dyn Options, _program: &dyn Program) {
        self.inner.options_changed_impl(options);
    }
}
