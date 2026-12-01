//! Port of `ghidra.app.analyzers.FunctionStartPreFuncAnalyzer` ("Function Start Pre Search"):
//! searches for the architecture and compiler specific patterns that are better found before any
//! code is disassembled, such as known patterns for ARM functions that handle switch tables and
//! don't return. It reads its pattern files through `prepatternconstraints.xml`.

use crate::app::analyzers::function_start_analyzer::FunctionStartAnalyzer;
use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::app::services::analyzer_type::AnalyzerType;
use crate::app::util::importer::message_log::MessageLog;
use crate::framework::options::Options;
use crate::program::model::address::AddressSetView;
use crate::program::model::listing::Program;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// The analyzer. Port of `FunctionStartPreFuncAnalyzer`.
pub struct FunctionStartPreFuncAnalyzer {
    inner: FunctionStartAnalyzer,
}

impl FunctionStartPreFuncAnalyzer {
    /// `FUNCTION_START_PRE_SEARCH`.
    pub const FUNCTION_START_PRE_SEARCH: &'static str = "Function Start Pre Search";

    const DESCRIPTION: &'static str = "Search for architecture/compiler specific patterns that are better found before any code is disassembled, such as known patterns for ARM functions that handle switch tables and don't return.";

    /// `FunctionStartPreFuncAnalyzer()`: a byte analyzer running just before block analysis,
    /// enabled by default and usable as a one-time analysis.
    pub fn new() -> Self {
        let mut inner = FunctionStartAnalyzer::with_description(
            Self::FUNCTION_START_PRE_SEARCH,
            Self::DESCRIPTION,
            AnalyzerType::ByteAnalyzer,
        );
        inner.use_pre_pattern_constraints();
        inner.base_mut().set_priority(AnalysisPriority::block_analysis().before());
        inner.base_mut().set_default_enablement(true);
        inner.base_mut().set_supports_one_time_analysis(true);
        FunctionStartPreFuncAnalyzer { inner }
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

impl Default for FunctionStartPreFuncAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractAnalyzer for FunctionStartPreFuncAnalyzer {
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
        self.inner.can_analyze_program(program)
    }

    fn register_options(&self, options: &mut dyn Options, _program: &dyn Program) {
        self.inner.register_options_impl(options);
    }

    fn options_changed(&mut self, options: &dyn Options, _program: &dyn Program) {
        self.inner.options_changed_impl(options);
    }
}
